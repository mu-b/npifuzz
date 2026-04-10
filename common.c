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

#include <stdarg.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "npifuzz.h"

#include "common.h"

void
cputime_start(clock_t *start)
{
  *start = clock();
}

double
cputime_secs(clock_t *start)
{
  clock_t end = clock();
  return (((double) (end-*start))/CLOCKS_PER_SEC);
}

void
fatal (const char *format, ...)
{
  va_list ap;

  va_start (ap, format);

  if (format)
    vfprintf (stderr, format, ap);

  va_end (ap);
  fflush (stderr);

  exit (EXIT_FAILURE);
}

void
warning (const char *format, ...)
{
  va_list ap;

  va_start (ap, format);

  if (format)
    vfprintf (stderr, format, ap);

  va_end (ap);
  fflush (stderr);
}

void
print_header(void)
{
  fprintf(stdout, PACKAGE_STRING " (" NPIFUZZ_URL ")\n"
          "by Neil Kettle <neil [at] digit-labs.org>.\n\n");
}
