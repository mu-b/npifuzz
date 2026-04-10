/*
 * Copyright (C) 2008 - Neil Kettle
 *  - Neil Kettle (neil@digit-labs.org)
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

#include "../config.h"

#ifdef DEBUG_ASSERT
# include <assert.h>
#endif
#include <string.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmacro-redefined"
#include "cudd.h"
#include "cuddInt.h"
#pragma GCC diagnostic pop

#include "../common.h"

/* #include "pqops.h" */

/* File: pqops.h
 * Desc: header file for heap manipulation functions
 * Author: Sriranga Veeraraghavan <srv@cisco.com>
 * Revision: $Id: pqops.h 2 2005-06-16 23:24:22Z ranga $
 */

/* define some constants,  */

#define MSGSIZE 128       /* max size of a debug message */
#define FAILED   -1       /* define -1 to indicate failure of some operations */
#define EMPTY     1       /* define  1 to indicate that the heap is empty */ 

/* just in case NULL is not defined */

#ifndef NULL
#define NULL    0
#endif

/* define some macros */

#define FREE(x)  free(x) ; x = NULL            /* core if free'ed pointer is used */
#define LEFT(x)  (2*x)                         /* left child of a node */
#define RIGHT(x) ((2*x)+1)                     /* right child of a node */
#define PARENT(x) (x/2)                        /* parent of a node */
#define SWAP(t,x,y) tmp = x ; x = y ; y = tmp  /* swap to variables */

/* global character array for debug & error messages */

char messages[MSGSIZE];

typedef unsigned short priority;

/* define a structure representing an individual node in the heap, and
 * make it a valid type for convenience */

typedef struct node {
    priority p;
    unsigned short depth;
    unsigned char sentinel;

    DdNode *node;
    DdNode *cube;
} node;

/* for convience in function declarations, typedef a pointer to a node
 * as its own type, node_ptr */

typedef node * node_ptr;

/* define a structure representing the heap, and make it a valid type
 * for convenience */

typedef struct binary_heap {
    int heap_size;
    int max_elems;
    node_ptr elements;
} binary_heap; 

/* function prototypes for functions which operate on a binary heap */
static void        heapify(binary_heap *a,int i);
/* static node_ptr    heap_max(binary_heap *a); */
static node        heap_extract_max(binary_heap *a);
static void        heap_insert(binary_heap *a,node key);
/* extern void        heap_delete(binary_heap *a,int i); */
/* extern void        heap_increase_key(binary_heap *a,int i,priority p); */
static void        heap_initalize(binary_heap *a,int nodes);
static void        heap_finalize(binary_heap *a);

/* function prototypes for functions which operate on a node */
static node        node_create(DdNode *,int,DdNode *,priority p);

/* function prototypes for helper functions */
static int         compare_priority(node i,node j);
static void        print_error(char *msg);

/* File: pqops.c
 * Desc: source file for heap manipulation functions
 * Author: Sriranga Veeraraghavan <srv@cisco.com>
 * Revision: $Id: pqops.c 2 2005-06-16 23:24:22Z ranga $
 */

/* Function which takes a heap rooted at the given index and make sure
 * that is confroms to the heap critera. Adapted from Introduction to
 * Algorithms (Cormen, Leiserson, Rivest 1990) page 143 */

void
heapify (binary_heap * a, int i)
{
  register int l, r, largest;

  l = LEFT (i);
  r = RIGHT (i);

  /* check the left child */

  largest = ((l <= a->heap_size &&
              compare_priority (a->elements[l], a->elements[i])) ? l : i);

  /* check the right child */

  if (r <= a->heap_size &&
      compare_priority (a->elements[r], a->elements[largest]))
    largest = r;

  if (largest != i)
    {
      /* swap nodes largest and i, then heapify */
      node tmp;

      SWAP (node, a->elements[i], a->elements[largest]);
      heapify (a, largest);
    }
}

/* Function to remove the max node from the heap and return it.  The
 * running time is O(lg(n)) since it performs only a costant amount of
 * work on top of the O(lg(n)) of heapify(). Adapted from Introduction
 * to Algorithms (Cormen, Leiserson, Rivest 1990) page 150 */

static node
heap_extract_max (binary_heap * a)
{
  node max;

  max.sentinel = 1;

  /* if there are elements in the heap, make the last item in the heap
   * the first one, shorten the heap by one and call heapify(). */

  if (a->heap_size >= 1)
    {
      max = a->elements[1];
      a->elements[1] = a->elements[(a->heap_size)--];
      heapify (a, 1);
    }

  return max;
}

/* Function to insert an element into the heap, worst case running
 * time is O(lg(n)) on an n element heap, since the path traced from
 * the new leaf to the root has at most length lg(n). This occurs when
 * the new leaf should be the root node.  Adapted from Introduction to
 * Algorithms (Cormen, Leiserson, Rivest 1990) page 150 */

static void
heap_insert (binary_heap * a, node key)
{
  register int i;

  /* if the heap already has the max number of elements we do not
   * allow more elements to be added */

  if (a->heap_size >= a->max_elems)
    {
      print_error ("Heap capacity exceeded, new element not added.");
      return;
    }

  /* increase the heap size to accomidate the new node, and set the
   * inital position of this node to be the last node in the heap */

  i = ++(a->heap_size);

  /* traverse the parth from the leaf to the root to find the a proper
   * place for the new element */

  while (i > 1 && compare_priority (key, a->elements[PARENT (i)]))
    {
      a->elements[i] = a->elements[PARENT (i)];
      i = PARENT (i);
    }

  /* insert the element at the position that was determined */

  a->elements[i] = key;
}

/* function to initalize a given binary heap */

static void
heap_initalize (binary_heap * a, int nodes)
{
  /* We initalize heap_size to zero, since a newly created heap
   * contains no elements. */

  a->heap_size = 0;

  /* we set the max elems to the requested number of nodes, and the
   * allocate enough space for this + 1 number of nodes, since the
   * heap is always numbered from 1, but array/pointer accesses are
   * always from 0. */

  a->max_elems = nodes;
  a->elements = (node_ptr) malloc (sizeof (node) * ((a->max_elems) + 1));

  /* mark the zero'th element of the heap a to be empty, just in case
   * it is every accessed */

  a->elements[0].sentinel = 1;
}

/* function to clean up after we are done with the heap */

static void
heap_finalize (binary_heap * a)
{
  FREE (a->elements);
}

/* function to create a node */

static node
node_create (DdNode *node_d, int depth, DdNode *cube_d, priority p)
{
  node n;

  n.p = p;
  n.sentinel = 0;
  n.node = node_d;
  n.cube = cube_d;
  n.depth = depth;

  return n;
}

/* function to compare the priority of two given nodes, this is a
 * wrapper for the given compare routine, since in all heap
 * comparisions, we are only interested in greater than or less than
 * operations */
static int
compare_priority (node i, node j)
{
  return (i.p < j.p);
}

/* function to print an error message */
static void
print_error (char *msg)
{
  printf ("# ERROR: %s\n", msg);
}

/* end pqops.h */

struct minPath {
  uint32_t distance;
};

static DdNode *
_computeWideningShortestPrimes(DdManager *Manager, st_table *table, DdNode *f,
                               const unsigned int numberNodes,
                               const unsigned int maxPrimes)
{
  int currentDepth, i, numPrimes;
  binary_heap heap;
  DdNode *approx;

  approx = DD_ONE(Manager);
  cuddRef(approx);

  heap_initalize(&heap, numberNodes * 1.2f);
  heap_insert(&heap, node_create(f, 0, approx, 0));

  currentDepth = numPrimes = 0;

  do {
    DdNode *maxNodeF, *F;
    node maxNode;
    
    // If heap is empty, get out now
    maxNode = heap_extract_max(&heap);
    if (maxNode.sentinel)
      break;

    maxNodeF = maxNode.node;
    currentDepth = maxNode.depth;

    F = Cudd_Regular(maxNodeF);

    if (cuddIsConstant(F))
    {
      if (maxNodeF == DD_ONE(Manager)) {
        // add this implicant
        DdNode *tmp, *prime;

        numPrimes++;
#ifdef DEBUG
        printf("numPrimes: %d\n", numPrimes);
#endif

        prime = Cudd_bddMakePrime(Manager, maxNode.cube, f);
        cuddRef(prime);
        tmp = Cudd_bddAnd(Manager, approx, Cudd_Not(prime));
        cuddRef(tmp);

        Cudd_RecursiveDeref(Manager, approx);
        Cudd_RecursiveDeref(Manager, prime);
        approx = tmp;
      }

      // release the cube, which isn't needed anymore
      Cudd_RecursiveDeref(Manager, maxNode.cube);
    }
    else
    {
      DdNode *currentVar, *t, *e, *pathT, *pathE;
      struct minPath *minPathT, *minPathE;

      t = cuddT(F);
      e = cuddE(F);
      if (Cudd_IsComplement(maxNodeF)) {
        t = Cudd_Not(t);
        e = Cudd_Not(e);
      }

      // get nodes from cache
      st_lookup(table, t, (void **) &minPathT);
      st_lookup(table, e, (void **) &minPathE);
#ifdef DEBUG_ASSERT
      assert(minPathT != NULL);
      assert(minPathE != NULL);
#endif
#ifdef DEBUG
      printf("currentDepth: %d e: %d t: %d\n", currentDepth,
             minPathT->distance, minPathE->distance);
#endif

      // compute path cubes
      currentVar = Cudd_bddIthVar(Manager, F->index);
      cuddRef(currentVar);
      pathT = Cudd_bddAnd(Manager, maxNode.cube, currentVar);
      cuddRef(pathT);
      pathE = Cudd_bddAnd(Manager, maxNode.cube, Cudd_Not(currentVar));
      cuddRef(pathE);

      Cudd_RecursiveDeref(Manager, currentVar);

      // construct two new elements for binary heap priority queue
      currentDepth++;
      heap_insert(&heap, node_create(t, currentDepth, pathT,
                                     currentDepth + minPathT->distance));
      heap_insert(&heap, node_create(e, currentDepth, pathE,
                                     currentDepth + minPathE->distance));
    }
    //printf("%d-primes, %d-entries\r", numPrimes, heap.heap_size);
  } while (numPrimes < maxPrimes);

  // we have to call Cudd_RecursiveDeref on all items in the heap
  for (i = 0; i < heap.heap_size; i++)
    if (!heap.elements[i].sentinel)
      Cudd_RecursiveDeref(Manager, heap.elements[i].cube);

  heap_finalize(&heap);

  return (approx);
}

static struct minPath *
_computeMinPathAux(st_table *table, struct minPath *distancePage, DdNode *f,
                   unsigned int * const currentIndex)
{
  struct minPath *curMinPath, *minPathT, *minPathE;
  DdNode *F, *t, *e;

  F = Cudd_Regular(f);

  /* Terminal case, exit if constant */
  if (cuddIsConstant(F))
    return (&distancePage[0]);

  /* Terminal case, cache */
  if (st_lookup(table, f, (void **) &curMinPath))
    return (curMinPath);

  curMinPath = &distancePage[*currentIndex];
  (*currentIndex)++;

  t = cuddT(F);
  e = cuddE(F);
  if (Cudd_IsComplement(f)) {
    t = Cudd_Not(t);
    e = Cudd_Not(e);
  }

  minPathT = _computeMinPathAux(table, distancePage, t, currentIndex);
  if (minPathT == NULL)
    return (NULL);

  minPathE = _computeMinPathAux(table, distancePage, e, currentIndex);
  if (minPathE == NULL)
    return (NULL);

  curMinPath->distance = ddMin(minPathT->distance, minPathE->distance) + 1;

#ifdef DEBUG
  printf("node: %p min_distance: %d\n", F, curMinPath->distance);
#endif

  if (st_insert(table, f, curMinPath) == ST_OUT_OF_MEM)
    return (NULL);

  return (curMinPath);
}

DdNode *
ComputeWideningShortestPathPrimes(DdManager * const Manager, DdNode *f,
                                  void *param)
{
  struct minPath *distancePage, *pathResult;
  unsigned int currentIndex, maxPrimes, numNodes, numItems;
  st_table *table;
  DdNode *approx;

  approx = DD_ONE(Manager);
  cuddRef(approx);

  /* if the number of primes required is zero, return true */
  maxPrimes = (unsigned int) param;
  if (maxPrimes == 0)
    return (approx);

  table = st_init_table(st_ptrcmp, st_ptrhash);
  if (table == NULL)
    return (NULL);

  /* allocate the page */
  numNodes = Cudd_DagSize(f);
  numItems = (numNodes * 2) + 1;
  distancePage = calloc(numItems, sizeof (struct minPath));
  if (distancePage == NULL) {
    approx = NULL;
    goto fail_no_page;
  }

#ifdef DEBUG
  printf ("sizeof(minPath): %d\n", sizeof (struct minPath));
  printf ("allocated: %d bytes\n", sizeof (struct minPath) * numItems);
#endif

  /* initialise constant nodes */
  distancePage[0].distance = 0;
  /* initialise the index */
  currentIndex = 1;

  f = Cudd_Not(f);

  clock_t start;

  cputime_start(&start);
  /* compute the distances and then approximate */
  pathResult = _computeMinPathAux(table, distancePage, f, &currentIndex);
  if (pathResult == NULL) {
    approx = NULL;
    goto fail;
  }
  printf("time: %f\n", cputime_secs(&start));

  approx = _computeWideningShortestPrimes(Manager, table, f, numNodes,
                                          maxPrimes);

fail:
  free(distancePage);

fail_no_page:
  st_free_table(table);

  return (approx);
}
