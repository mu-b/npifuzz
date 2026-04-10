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

#ifndef _NPIFUZZ_H
#define _NPIFUZZ_H

#define NPIFUZZ_URL   "http://github.com/XXXXX"

/* return flags */

#define NPIF_ERR      -1
#define NPIF_OK       0


/* default option values */
#define NPIFUZZ_DEFLAYEROFFSET  20 + 8
#define NPIFUZZ_DEFMAXPCAPPKTS  -1
#define NPIFUZZ_DEFREORDER      DB_REORDER_ON
#define NPIFUZZ_DEFGARBAGE      DB_GARBAGE_ON

/* value flags */

#define MAX_BUFSIZE         512
#define MAX_ARGSIZE         MAX_BUFSIZE

extern char *arg_progname;

#endif
