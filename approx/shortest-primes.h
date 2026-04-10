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

#ifndef _SHORTEST_PRIMES_H
#define _SHORTEST_PRIMES_H

#include "../db.h"

DdNode *
ComputeWideningShortestPathPrimes(DdManager *Manager, DdNode *f,
                                  void *param);

#endif /* _SHORTEST_PRIMES_H */
