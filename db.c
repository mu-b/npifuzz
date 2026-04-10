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

#ifdef DEBUG_ASSERT
# include <assert.h>
#endif
#ifdef DEBUG_APPROX_CHK
# include <assert.h>
#endif
#ifdef HAVE_INTTYPES_H
# include <inttypes.h>
#endif
#include <string.h>

#include "cudd.h"
#include "dddmp.h"

#include "common.h"

#include "approx/shortest-primes.h"
#include "db.h"

#include "npifuzz.h"

void
DB_Free(struct DB_Manager *Manager)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(Manager->Cudd_mgr != NULL);
#endif

  /* recursively dereference all nodes in the manager */
  for (int i = 0; i < Manager->DB_numNodes; i++) {
    struct DB_Node *Root = &Manager->DB_nodes[i];
#ifdef DEBUG_ASSERT
    assert(Root->node != NULL);
#endif
    Cudd_RecursiveDeref(Manager->Cudd_mgr, Root->node);
  }

  // quit the CUDD manager and free
  Cudd_Quit(Manager->Cudd_mgr);
  free(Manager);
}

struct DB_Manager *
DB_Initialise(int approx, int autoreorder, int autogarbage)
{
  struct DB_Manager *Manager;
  DdManager *Cudd_mgr;

  Manager = malloc(sizeof (struct DB_Manager));
  if (Manager == NULL)
    fatal("%s: out of memory allocating %d-bytes\n",
          __FUNCTION__, sizeof (struct DB_Manager));

#ifdef DEBUG_ASSERT
  memset(Manager, 0, sizeof (struct DB_Manager));
#endif

  /* set options */
  Manager->enable_approx      = approx;
  Manager->enable_autoreorder = autoreorder;
  Manager->enable_autogarbage = autogarbage;
  Manager->enabled_reorder_algos = NPI_COMPRESS_SIFT | NPI_COMPRESS_RANDOM;

  /* initialise CUDD */
  Cudd_mgr = Cudd_Init(0, CUDD_DEFAULT_VARS, CUDD_UNIQUE_SLOTS,
                       CUDD_CACHE_SLOTS, 0);
  if (Cudd_mgr == NULL)
    fatal("%s: failed initialising CUDD manager\n", __FUNCTION__);

  if (Manager->enable_autoreorder) {
    Cudd_EnableReorderingReporting(Cudd_mgr);
    Cudd_AutodynEnable(Cudd_mgr, CUDD_REORDER_RANDOM);
  }

  if (!Manager->enable_autogarbage)
    Cudd_DisableGarbageCollection(Cudd_mgr);

  Manager->DB_fileName[0] = 0;

  Manager->Cudd_mgr     = Cudd_mgr;
  Manager->Cudd_vars    = NULL;
  Manager->Cudd_bytes   = NULL;
  Manager->Cudd_numVars = 0;
  Manager->Cudd_one     = Cudd_ReadOne(Cudd_mgr);
  Manager->Cudd_zero    = Cudd_Not(Cudd_ReadOne(Cudd_mgr));

  Manager->DB_numNodes = 0;
  for (int i = 0; i < DB_MAX_NODES; i++) {
    Manager->DB_nodes[i].node = NULL;
    Manager->DB_nodes[i].is_approx = 0;
    Manager->DB_nodes[i].over_approx = 0;
  }

  return (Manager);
}

void
DB_SetFilename(struct DB_Manager *Manager, const char *fileName)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
#endif

  strncpy(Manager->DB_fileName, fileName, sizeof (Manager->DB_fileName) - 1);
  Manager->DB_fileName[sizeof (Manager->DB_fileName) - 1] = 0;
}

int
DB_CountNodes(struct DB_Manager *Manager,
              int *totalNodes, int *totalSharedNodes)
{
  unsigned int nodeCount, nodeSharedCount;
  DdNode *fNodes[DB_MAX_NODES];

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(totalNodes != NULL && totalSharedNodes != NULL);
#endif

  for (int i = nodeCount = 0; i < Manager->DB_numNodes; i++)
    nodeCount += Cudd_DagSize(Manager->DB_nodes[i].node);

  for (int i = 0; i < Manager->DB_numNodes; i++)
    fNodes[i] = Manager->DB_nodes[i].node;
  nodeSharedCount = Cudd_SharingSize(fNodes, Manager->DB_numNodes);

  *totalNodes = nodeCount;
  *totalSharedNodes = nodeSharedCount;

  return (NPIF_OK);
}

void
DB_DisableReordering(struct DB_Manager *Manager)
{
  Cudd_AutodynDisable(Manager->Cudd_mgr);
}

void
DB_EnableReordering(struct DB_Manager *Manager, Cudd_ReorderingType method)
{
  Cudd_AutodynEnable(Manager->Cudd_mgr, method);
}

void
DB_SetReorderingAlgos(struct DB_Manager *Manager, const int algoTypes)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
#endif

  Manager->enabled_reorder_algos = algoTypes;
}

void
DB_ReorderVariables(struct DB_Manager *Manager, const int level)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
#endif

  if (level == 0)
    return;

  DdManager *Cudd_mgr = Manager->Cudd_mgr;
  Cudd_EnableReorderingReporting(Cudd_mgr);
  Cudd_ReduceHeap(Cudd_mgr, CUDD_REORDER_SIFT, 0);
  if (level >= 2)
    Cudd_ReduceHeap(Cudd_mgr, CUDD_REORDER_SIFT, 0);
  if (level >= 3)
    Cudd_ReduceHeap(Cudd_mgr, CUDD_REORDER_GROUP_SIFT, 0);
  if (level >= 4) {
    for (int i = 0; i < level; i++) {
      if (i % 4 == 0)
        Cudd_ReduceHeap(Cudd_mgr, CUDD_REORDER_SIFT, 0);

      Cudd_ReduceHeap(Cudd_mgr, CUDD_REORDER_RANDOM, 0);
    }
  }
}

static Cudd_ReorderingType
DB_GetReorderingType(const CompressType type)
{
  switch (type) {
    case NPI_COMPRESS_SIFT:
      return CUDD_REORDER_SIFT;
    case NPI_COMPRESS_SIFT_GROUP:
      return CUDD_REORDER_GROUP_SIFT;
    case NPI_COMPRESS_SIFT_SYMM:
      return CUDD_REORDER_SYMM_SIFT;
    case NPI_COMPRESS_WINDOW:
      return CUDD_REORDER_WINDOW2;
    case NPI_COMPRESS_LINEAR:
      return CUDD_REORDER_LINEAR;
    case NPI_COMPRESS_RANDOM:
      return CUDD_REORDER_RANDOM;
    case NPI_COMPRESS_MAX:
      break;
  }

#ifdef DEBUG_ASSERT
  assert(0);
#endif
  return (-1);
}

void
DB_ReorderVariablesWithAlgo(struct DB_Manager *Manager, const int algo)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
#endif

  DdManager *Cudd_mgr = Manager->Cudd_mgr;
  Cudd_EnableReorderingReporting(Cudd_mgr);
  Cudd_ReduceHeap(Cudd_mgr, DB_GetReorderingType(algo), 0);
}

void
DB_ReorderVariablesHueristic(struct DB_Manager *Manager, int *terminate)
{
  long nodeCount = Cudd_ReadNodeCount(Manager->Cudd_mgr);
  int staticCount = 0;

  // we employ a simple algorithm, run through each algorithm and apply it
  // recording the resulting size of the nodes in the manager. If the number
  // of nodes in the manager does not reduce for 2-or-more applications of
  // each of the algorithms, a random reordering is used to re-seed the
  // process and we continue.
  for (int i = NPI_COMPRESS_SIFT; i < NPI_COMPRESS_MAX; i <<= 1)
  {
    if (Manager->enabled_reorder_algos & i) {
      DB_ReorderVariablesWithAlgo(Manager, i);

    long tempCount = Cudd_ReadNodeCount(Manager->Cudd_mgr);
    if (nodeCount != tempCount) {
      nodeCount = tempCount;
      staticCount = 0;
    } else {
      staticCount++;
      if (staticCount >= 2)
        while (*terminate != 1 &&
               nodeCount == Cudd_ReadNodeCount(Manager->Cudd_mgr))
          DB_ReorderVariablesWithAlgo(Manager, NPI_COMPRESS_RANDOM);
        }
    }
  }
}

int
DB_ParseReorderTypes(const char *algoString, int *types)
{
  static struct algoMap
  {
    char *name;
    CompressType type;
  } algos[] = {
    { "sift", NPI_COMPRESS_SIFT },
    { "sift-group", NPI_COMPRESS_SIFT_GROUP },
    { "sift-symm", NPI_COMPRESS_SIFT_SYMM },
    { "window", NPI_COMPRESS_WINDOW },
    { "linear", NPI_COMPRESS_LINEAR },
    { "random", NPI_COMPRESS_RANDOM } };
  int reorderAlgos = 0;
  char *ptr;

#ifdef DEBUG_ASSERT
  assert(algoString != NULL);
#endif

  ptr = strtok((char *) algoString, ",");
  while (ptr != NULL)
  {
    int ok = NPIF_ERR;

    for (int i = 0; i < sizeof algos / sizeof algos[0]; i++)
    {
      if (strcmp(ptr, algos[i].name) == 0) {
        reorderAlgos |= algos[i].type;
        printf ("adding %08X\n", algos[i].type);
        ok = NPIF_OK;
        break;
      }
    }

    if (ok != NPIF_OK) {
      warning("%s: unrecognised algorithm name \"%s\"\n", arg_progname, ptr);
      return (NPIF_ERR);
    }

    ptr = strtok(NULL, ",");
  }

  if (types != NULL)
    *types = reorderAlgos;

  return (NPIF_OK);
}


void
DB_ApproximateFunctions(struct DB_Manager *Manager, ApproximationType algo,
                        const int quality)
{
  DdNode *aNodes[DB_MAX_NODES];
  ApproxFunc algoFunc = NULL;
  DdManager *Cudd_mgr;

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
#endif

  // find the approximation algo function
  switch(algo) {
    case NPI_APPROX_SHORTPRIME:
      algoFunc = ComputeWideningShortestPathPrimes;
      //algoQuality = DB_GetApproxAlgoQuality(algo, quality);
      break;
    case NPI_APPROX_RANDOMPRIME:
    case NPI_APPROX_KPRIME:
      break;
  }

#ifdef DEBUG_ASSERT
  assert(algoFunc != NULL);
#endif

  Cudd_mgr = Manager->Cudd_mgr;
  for (int i = 0; i < Manager->DB_numNodes; i++) {
    aNodes[i] = algoFunc(Cudd_mgr, Manager->DB_nodes[i].node, (void *) (1<<14));

#ifdef DEBUG_APPROX_CHK
    assert(Cudd_bddLeq(Cudd_mgr, Manager->DB_nodes[i].node, aNodes[i]));
#endif

    fprintf(stdout, "%d-nodes\n",  Cudd_DagSize(aNodes[i]));
  }

  for (int i = 0; i < Manager->DB_numNodes; i++) {
    Cudd_RecursiveDeref(Cudd_mgr, Manager->DB_nodes[i].node);
    Manager->DB_nodes[i].node = aNodes[i];
    Manager->DB_nodes[i].is_approx = 1;
  }
}

int
DB_WriteFile(struct DB_Manager *Manager, FILE *filen)
{
  DdNode *fNodes[DB_MAX_NODES];
  int i, result, reorder;
  Cudd_ReorderingType method;

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(Manager->DB_numNodes < DB_MAX_NODES);
#endif

  reorder = Cudd_ReorderingStatus(Manager->Cudd_mgr, &method);
  if (reorder)
    DB_DisableReordering(Manager);

  // build array of nodes to write out
  for (i = 0; i < Manager->DB_numNodes; i++)
    fNodes[i] = Manager->DB_nodes[i].node;

  // write out the diagrams to the file
  result = Dddmp_cuddBddArrayStore(Manager->Cudd_mgr, NULL,
                                   Manager->DB_numNodes, fNodes,
                                   NULL, NULL, NULL,
                                   DDDMP_MODE_BINARY, 0,
                                   Manager->DB_fileName, filen);

  if (reorder)
    DB_EnableReordering(Manager, method);

  return (result == DDDMP_SUCCESS ? NPIF_OK : NPIF_ERR);
}

int
DB_SaveFile(struct DB_Manager *Manager)
{
  FILE *filen = fopen(Manager->DB_fileName, "w");
  return (DB_WriteFile(Manager, filen));
}

int
DB_ReadFileHeader(struct DB_Manager *Manager,
                  int *numVars, int **varIds, int **varPerm)
{
  int numSupportVars, result, *varAuxIds, tempNumRoots;
  char **suppVarNames, **orderedVarNames;
  Dddmp_DecompType ddType;

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(numVars != NULL && varIds != NULL && varPerm != NULL);
#endif

  // read the header from the file, we only pass the filename here to avoid
  // pushing the file descriptor past the header
  result = Dddmp_cuddHeaderLoad(&ddType,
                                numVars, &numSupportVars,
                                &suppVarNames, // support variable names
                                &orderedVarNames, // variable names
                                varIds, varPerm,
                                &varAuxIds,
                                &tempNumRoots,
                                Manager->DB_fileName, NULL);
#ifdef DEBUG_ASSERT
  assert(ddType == DDDMP_BDD);
  assert(numSupportVars <= *numVars);
  assert(tempNumRoots <= DB_MAX_NODES);
#endif

  // calculate the variable ordering suitable for a call to Cudd_ShuffleHeap
  // stored in the header.
  //
  // Take into account the fact that after approximation, the number of
  // variables in the support of the function roots may not be equal to the
  // number of variables.
  int *newVarPerm = calloc(*numVars, sizeof (int));
  if (newVarPerm == NULL)
    fatal("%s: out of memory allocating %d-bytes\n",
          __FUNCTION__, *numVars * sizeof (int));

  // calculate the permutation, handle the case where the support size is not
  // equal to the number of variables.
  //
  // In this case we *cannot* know the relative order of variables that aren't
  // present in the support set read from the file. As such, we just set all
  // variables to to their relative position and add those we read from the
  // file in afterwards.
  if (numSupportVars < *numVars)
    for (int i = 0; i < *numVars; i++)
      newVarPerm[i] = i;
  for (int i = 0; i < numSupportVars; i++)
    newVarPerm[(*varPerm)[i]] = (*varIds)[i];

  free(*varPerm);
  *varPerm = newVarPerm;

  // free allocated memory that isn't returned
  if (suppVarNames != NULL)
    free(suppVarNames);
  if (orderedVarNames != NULL)
    free(orderedVarNames);
  if (varAuxIds != NULL)
    free(varAuxIds);

  return (result == DDDMP_SUCCESS ? NPIF_OK : NPIF_ERR);
}

int
DB_ReadFile(struct DB_Manager *Manager, FILE *filen)
{
  DdNode **fNodes;
  int i, numRoots, numVars, result, reorder, *varIds, *varPerm;
  Cudd_ReorderingType method;

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(Manager->Cudd_mgr != NULL);
  assert(Manager->DB_numNodes == 0);
#endif

  result = DB_ReadFileHeader(Manager, &numVars, &varIds, &varPerm);
  if (result != NPIF_OK)
    return (result);

  reorder = Cudd_ReorderingStatus(Manager->Cudd_mgr, &method);
  if (reorder)
    DB_DisableReordering(Manager);

  DB_InitVariables(Manager, numVars);
  Cudd_ShuffleHeap(Manager->Cudd_mgr, varPerm);

  free(varPerm);
  free(varIds);

  /* read in the diagrams from the file */
  numRoots = Dddmp_cuddBddArrayLoad(Manager->Cudd_mgr,
                                    DDDMP_ROOT_MATCHLIST,
                                    NULL, DDDMP_VAR_MATCHIDS, NULL, NULL, NULL,
                                    DDDMP_MODE_BINARY,
                                    Manager->DB_fileName, filen,
                                    &fNodes);
  result = numRoots == 0 ? DDDMP_FAILURE : DDDMP_SUCCESS;

#ifdef DEBUG
  assert(numRoots <= DB_MAX_NODES);
  assert(Manager->DB_numNodes + numRoots < DB_MAX_NODES);
#endif

  if (reorder)
    DB_EnableReordering(Manager, method);

  // copy in the newly constructed nodes
  for (i = 0; i < numRoots; i++)
    Manager->DB_nodes[i].node = fNodes[i];

  // remember the number we read in
  Manager->DB_numNodes = numRoots;

  // free the allocated array of nodes
  free(fNodes);

  return (result == DDDMP_SUCCESS ? NPIF_OK : NPIF_ERR);
}

int
DB_LoadFile(struct DB_Manager *Manager)
{
  FILE *filen = fopen(Manager->DB_fileName, "r");
  return (DB_ReadFile(Manager, filen));
}

void
DB_InitByte(struct DB_Manager *Manager, int byteIndex, int numVars)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(byteIndex >= 0);
  assert(numVars <= NET_MAX_BYTE_VARS);
#endif

  Manager->Cudd_bytes[byteIndex].numVars = numVars;

  for (int i = 0; i < numVars; i++) {
    DdNode *newVar = Cudd_bddNewVar(Manager->Cudd_mgr);
    Manager->Cudd_bytes[byteIndex].bits[i] = newVar;
    Manager->Cudd_vars[Manager->Cudd_numVars] = newVar;
    Manager->Cudd_numVars++;
  }
}

int
DB_InitVariables(struct DB_Manager *Manager, int numVars)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(numVars > 0 && numVars % NET_MAX_BYTE_VARS == 0);
  assert(Manager->Cudd_vars == NULL);
  assert(Manager->Cudd_bytes == NULL);
#endif

  Manager->Cudd_vars = malloc(numVars * sizeof (DdNode *));
  if (Manager->Cudd_vars == NULL)
    fatal("%s: out of memory allocating %d-bytes\n",
          __FUNCTION__, numVars * sizeof (DdNode *));

  int numBytes = numVars / NET_MAX_BYTE_VARS;
  Manager->Cudd_bytes = malloc(numBytes * sizeof (struct DB_Byte));
  if (Manager->Cudd_bytes == NULL)
    fatal("%s: out of memory allocating %d-bytes\n",
          __FUNCTION__, numBytes * sizeof (struct DB_Byte));

  for (int i = 0; i < numBytes; i++)
    DB_InitByte(Manager, i, NET_MAX_BYTE_VARS);

  return (NPIF_OK);
}

int
DB_InitBytes(struct DB_Manager *Manager, int numBytes)
{
#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(numBytes > 0 && numBytes <= 65536);
#endif

  return (DB_InitVariables(Manager, numBytes * NET_MAX_BYTE_VARS));
}

DdNode *
DB_Build_ByteFromChar(struct DB_Manager *Manager, const int byteIndex,
                      const unsigned char byteChar)
{
  DdManager *Cudd_mgr;
  struct DB_Byte *byte;
  DdNode *cube;

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(byteIndex >= 0);
  assert(byteIndex < Manager->Cudd_numVars);
#endif

  Cudd_mgr = Manager->Cudd_mgr;
  byte = &Manager->Cudd_bytes[byteIndex];

  cube = Manager->Cudd_one;
  Cudd_Ref(cube);

  for (int i = 0; i < byte->numVars; i++) {
    unsigned char bit = (byteChar & (1 << i)) >> i;

    /* change to Cudd_bddIte() */
    DdNode *temp = Cudd_bddAnd(Cudd_mgr, cube, bit ? byte->bits[i]
                                                   : Cudd_Not(byte->bits[i]));
    if (temp == NULL) {
      Cudd_RecursiveDeref(Cudd_mgr, cube);
      return (NULL);
    }

    Cudd_Ref(temp);
    Cudd_RecursiveDeref(Cudd_mgr, cube);
    cube = temp;
  }

  return (cube);
}

int
DB_NodesAddCube(struct DB_Manager *Manager, DdNode *cube)
{
  int numNodes;

#ifdef DEBUG_ASSERT
  assert(Manager != NULL);
  assert(cube != NULL);
#endif

  numNodes = Manager->DB_numNodes;

  for (int i = 0; i < numNodes; i++) {
    DdNode *temp, *Node;

    Node = Manager->DB_nodes[i].node;
    temp = Cudd_bddOr(Manager->Cudd_mgr, cube, Node);
    if (temp == NULL)
      return (NPIF_ERR);

    Cudd_Ref(temp);
    Cudd_RecursiveDeref(Manager->Cudd_mgr, Node);
    Manager->DB_nodes[i].node = temp;
  }

  return (NPIF_OK);
}

DdNode *
DB_Build_BytesFromPkt(struct DB_Manager *Manager,
                      const unsigned char *pbuf, int pbuf_len)
{
  DdNode *pktNode;
  int i;

  if (Manager == NULL || pbuf == NULL || pbuf_len <= 0)
    return (NULL);

  pktNode = Manager->Cudd_one;
  Cudd_Ref(pktNode);

  for (i = 0; i < pbuf_len; i++) {
    DdNode *byteNode, *temp;

    byteNode = DB_Build_ByteFromChar(Manager, i, pbuf[i]);
    if (byteNode == NULL) {
      Cudd_RecursiveDeref(Manager->Cudd_mgr, pktNode);
      return (NULL);
    }

    temp = Cudd_bddAnd(Manager->Cudd_mgr, byteNode, pktNode);
    Cudd_Ref(temp);

    Cudd_RecursiveDeref(Manager->Cudd_mgr, byteNode);
    Cudd_RecursiveDeref(Manager->Cudd_mgr, pktNode);
    pktNode = temp;
  }

  return (pktNode);
}

int
DB_Build_FromPcap(struct DB_Manager *Manager, struct pkthead *pkt_head)
{
  struct pktlist *pkt_list;
  int bytesProcessed, pktsProcessed, result;
  int pbuf_len_max;

  if (Manager == NULL || pkt_head == NULL)
    return (NPIF_ERR);

  if (pkt_head->npkts == 0)
    return (NPIF_ERR);

  result = net_pktlist_get_max_len(pkt_head, 0, &pbuf_len_max);
  if (result != NPIF_OK)
    return (NPIF_ERR);

  warning("[%s] creating %d-variable\n", __FUNCTION__, pbuf_len_max * 8);

  DB_InitBytes(Manager, pbuf_len_max);

  Manager->DB_numNodes = 1;
  Manager->DB_nodes[0].node = Manager->Cudd_zero;
  Cudd_Ref(Manager->DB_nodes[0].node);

  pkt_list = pkt_head->list;
  bytesProcessed = pktsProcessed = 0;

  do {
    DdNode *pktNode;

    pktNode = DB_Build_BytesFromPkt(Manager, pkt_list->pbuf, pkt_list->pbuf_len);
    if (pktNode == NULL)
      return (NPIF_ERR);

    fprintf(stdout, "[db_build] node has %d-nodes\n", Cudd_DagSize(pktNode));

    result = DB_NodesAddCube(Manager, pktNode);
    if (result != NPIF_OK) {
      Cudd_RecursiveDeref(Manager->Cudd_mgr, pktNode);
      return (result);
    }

    Cudd_RecursiveDeref(Manager->Cudd_mgr, pktNode);

    bytesProcessed += pkt_list->pbuf_len;
    pktsProcessed++;

    int numNodes = Cudd_DagSize(Manager->DB_nodes[0].node);
    warning("[%s] Adding packets [pcap: %d-packets, %d-bytes] " \
            "[db: %d-nodes, entropy: %1.4f b/byte]\n",
            __FUNCTION__, pktsProcessed, bytesProcessed,
            numNodes, (float) numNodes / bytesProcessed);
  } while ((pkt_list = pkt_list->next));

  return (NPIF_OK);
}
