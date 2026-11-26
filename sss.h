/*
 * ShamirSecretSharing - A C language implementation of Shamir's secret sharing algorithm
 * Copyright (C) 2015-2023 G. David Butler <gdb@dbSystems.com>
 *
 * This file is part of ShamirSecretSharing
 *
 * ShamirSecretSharing is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * ShamirSecretSharing is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef __SSS_H__
#define __SSS_H__

/* all buffers of values are the same length */
/* to create N values with a M value threshold of some reference value */
/*   input point X is the reference value */
/*   input point(s) 0 to 255 (except X) (M - 1) (cryptographically random) values */
/*   output point(s) 0 to 255 (except X) (N) values */
/*   (an output point X is the reference value itself) */
/* to recover the reference value from M values */
/*   input point(s) 0 to 255 (except X) (M) values */
/*   output point X is the recovered reference value */
/* preconditions: */
/*   ip, op, iv and ov must not be null */
/*   all points in ip must be unique */
/*   all pointers in iv and ov must be valid */
/*   input and output value buffers must not overlap */
/*   in and on have to be less than, or equal to, 256 */
/*   each value buffer must be at least ln bytes */
/* caller responsible for clearing sensitive data from buffers */
/* the points, as well as the values, may be the caller's secret: before */
/* returning, sss zeroes, with volatile stores, each object it declares */
/* that held a point or anything derived from one, as far as its in */
/* and on points reach; nothing is promised about copies a compiler */
/* makes in registers, spill slots or temporaries */
/* Side-channel note: the implementation uses data-dependent lookups into */
/* a 64 KB multiplication table, indexed by values and by points. Memory */
/* access patterns leak secret bytes, and secret points, through cache */
/* timing to any observer co-resident on the CPU (SMT sibling, same-host */
/* VM). Callers securing a high-value secret from such an adversary */
/* should isolate this code (dedicated core, no co-tenants). */
void
sss(
  const unsigned char *ip /* input points */
 ,const unsigned char *op /* output points */
 ,unsigned char *const *iv /* input value buffers */
 ,unsigned char *const *ov /* output value buffers */
 ,unsigned int in /* number of ip and iv */
 ,unsigned int on /* number of op and ov */
 ,unsigned int ln /* length of each value buffer */
);

#endif /* __SSS_H__ */
