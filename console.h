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

#ifndef _CONSOLE_H
#define _CONSOLE_H

#include <time.h>

struct console_handler {
  char **lines;
  struct timeval *times;
  size_t num_lines;

  int current_index;
  int print_level;
  int buffered;
};

int
console_initialise(struct console_handler *console, const int level,
                   const int buffered, const int num_lines);
void console_free(struct console_handler *console);
void console_print(struct console_handler *console, int level, char *format,\
                   ...);

#endif
