/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SPICULE_MMAP_ADDRESS_H
#define SPICULE_MMAP_ADDRESS_H

#include <stddef.h>
#include <stdint.h>

static inline size_t pground(size_t n, unsigned page_size) __attribute__((pure));
static inline size_t pground(size_t n, unsigned page_size)
{
	return (n + page_size - 1) & ~(size_t)(page_size - 1);
}

/* Mapping and NT region boundaries can belong to unrelated C objects.
 * Compare or subtract their integer addresses. */
static inline int addr_lt(const void *a, const void *b) __attribute__((pure));
static inline int addr_lt(const void *a, const void *b)
{
	return (uintptr_t)a < (uintptr_t)b;
}

static inline int addr_le(const void *a, const void *b) __attribute__((pure));
static inline int addr_le(const void *a, const void *b)
{
	return (uintptr_t)a <= (uintptr_t)b;
}

static inline int addr_gt(const void *a, const void *b) __attribute__((pure));
static inline int addr_gt(const void *a, const void *b)
{
	return (uintptr_t)a > (uintptr_t)b;
}

static inline int addr_ge(const void *a, const void *b) __attribute__((pure));
static inline int addr_ge(const void *a, const void *b)
{
	return (uintptr_t)a >= (uintptr_t)b;
}

static inline size_t addr_diff(const void *a, const void *b) __attribute__((pure));
static inline size_t addr_diff(const void *a, const void *b)
{
	return (size_t)((uintptr_t)a - (uintptr_t)b);
}

#endif
