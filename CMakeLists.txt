#
# CMakeLists.txt -- top-level build for npifuzz
#
# This file is part of npifuzz,
# Copyright (C) 2016 - Neil Kettle
#

cmake_minimum_required(VERSION 3.14)
project(npifuzz VERSION 0.9.1 LANGUAGES C)

# ============================================================================ #
# Build options
# ============================================================================ #

option(NPIFUZZ_BUILD_PYTHON "Build Python 3 scripting support" OFF)
option(NPIFUZZ_BUILD_LUA    "Build Lua 5.x scripting support"  OFF)

# ============================================================================ #
# Generated config.h
# ============================================================================ #

configure_file(config.h.in ${CMAKE_CURRENT_BINARY_DIR}/config.h)

# ============================================================================ #
# Dependencies
# ============================================================================ #

# CUDD submodule
set(CUDD_CPP      OFF CACHE BOOL "" FORCE)
set(CUDD_SHARED   OFF CACHE BOOL "" FORCE)
set(CUDD_NANOTRAV OFF CACHE BOOL "" FORCE)
add_subdirectory(external/cudd)

# The CUDD cmake always adds nanotrav but forgets -lm; exclude it from our build.
set_target_properties(cudd_nanotrav PROPERTIES EXCLUDE_FROM_ALL TRUE)

# libpcap
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)

# ============================================================================ #
# Core static library (shared by all executables)
# ============================================================================ #

set(CORE_SOURCES
    common.c
    console.c
    db.c
    net.c
    pcap.c
    process.c
    approx/antiunify.c
    approx/equiv.c
    approx/list.c
    approx/lookup.c
    approx/shortest-primes.c
)

add_library(npifuzz_core STATIC ${CORE_SOURCES})

target_include_directories(npifuzz_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_BINARY_DIR}
        ${PCAP_INCLUDE_DIRS}
        # CUDD's generated config.h lives one level above each cudd sub-target's
        # binary dir; util.h does #include "config.h" so we must expose it.
        ${CMAKE_BINARY_DIR}/external/cudd
)

target_compile_options(npifuzz_core
    PUBLIC -Wall -g -O2 -DHAVE_CONFIG_H
)

# cudd links its sub-libraries (util, st, epd, mtr) PRIVATELY, so their public
# include directories do not propagate to consumers.  List them explicitly so
# that headers like cuddInt.h -> st.h and dddmp.h -> util.h resolve correctly.
target_link_libraries(npifuzz_core
    PUBLIC cudd cudd_dddmp cudd_util cudd_st cudd_epd cudd_mtr ${PCAP_LIBRARIES} m
)

# ============================================================================ #
# Executables
# ============================================================================ #

foreach(PROG npifuzz npifuzz-db-approx npifuzz-db-compress npifuzz-db-create)
    add_executable(${PROG} ${PROG}.c)
    target_link_libraries(${PROG} PRIVATE npifuzz_core)
endforeach()

# ============================================================================ #
# Python 3 scripting (optional)
# ============================================================================ #

if(NPIFUZZ_BUILD_PYTHON)
    find_package(Python3 REQUIRED COMPONENTS Interpreter Development)
    target_compile_definitions(npifuzz_core PUBLIC ENABLE_PYTHON)
    target_sources(npifuzz PRIVATE py-handler.c)
    target_link_libraries(npifuzz PRIVATE Python3::Python)
    target_include_directories(npifuzz PRIVATE ${Python3_INCLUDE_DIRS})
    message(STATUS "Python 3 scripting: enabled (${Python3_VERSION})")
else()
    message(STATUS "Python 3 scripting: disabled (use -DNPIFUZZ_BUILD_PYTHON=ON)")
endif()

# ============================================================================ #
# Lua scripting (optional)
# ============================================================================ #

if(NPIFUZZ_BUILD_LUA)
    pkg_check_modules(LUA lua5.4)
    if(NOT LUA_FOUND)
        pkg_check_modules(LUA lua5.3)
    endif()
    if(NOT LUA_FOUND)
        pkg_check_modules(LUA REQUIRED lua)
    endif()
    target_compile_definitions(npifuzz_core PUBLIC ENABLE_LUA)
    target_sources(npifuzz PRIVATE lua-handler.c)
    target_include_directories(npifuzz PRIVATE ${LUA_INCLUDE_DIRS})
    target_link_libraries(npifuzz PRIVATE ${LUA_LIBRARIES})
    message(STATUS "Lua scripting: enabled")
else()
    message(STATUS "Lua scripting:    disabled (use -DNPIFUZZ_BUILD_LUA=ON)")
endif()

# ============================================================================ #
# Install
# ============================================================================ #

include(GNUInstallDirs)
install(TARGETS npifuzz npifuzz-db-approx npifuzz-db-compress npifuzz-db-create
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
