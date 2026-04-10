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

#include <stdarg.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "console.h"

#include "npifuzz.h"

int
console_initialise(struct console_handler *console, const int level,
                   const int buffered, const int num_lines)
{
#ifdef DEBUG_ASSERT
  assert(console != NULL);
#endif

  console->current_index = 0;
  console->print_level = level;
  console->buffered = buffered;
  console->num_lines = num_lines;

  // allocate buffers for printing
  console->lines = malloc(console->num_lines * sizeof (console->lines[0]));
  if (console->lines == NULL)
    return (NPIF_ERR);

  console->times = malloc(console->num_lines * sizeof (console->times[0]));
  if (console->times == NULL) {
    free(console->lines);
    return (NPIF_ERR);
  }

  // zero the newly allocated buffers
  memset(console->lines, 0, console->num_lines * sizeof (console->lines[0]));
  memset(console->times, 0, console->num_lines * sizeof (console->times[0]));

  return (NPIF_OK);
}

void
console_free(struct console_handler *console)
{
  for (int i = 0; i < console->num_lines; i++)
    if (console->lines[i] != NULL)
      free(console->lines[i]);
  free(console->lines);
  free(console->times);
}

void
console_print(struct console_handler *console, int level, char *format, ...)
{
  va_list ap;

#ifdef DEBUG_ASSERT
  assert(console != NULL);
#endif

  if (level > console->print_level)
    return;

  va_start(ap, format);

  if (format) {
    if (console->buffered == 0) {
      vfprintf(stdout, format, ap);
      fprintf(stdout, "\n");
    } else {
      char buf[1024];
      int len = vsnprintf(buf, sizeof buf, format, ap);

      if (len > 128)
        strncpy(&buf[128-4], "...", 4);

      console->current_index = (console->current_index++) % console->num_lines;
      if (console->lines[console->current_index] != NULL)
        free(console->lines[console->current_index]);

      console->lines[console->current_index] = strdup(buf);
    }
  }

  va_end(ap);
  if (console->buffered == 0)
    fflush(stdout);
}
