/*
 * Copyright (C) 2013 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <hardware/memtrack.h>

#include "memtrack_sprd.h"

#define ARRAY_SIZE(x) (sizeof(x)/sizeof(x[0]))
#define min(x, y) ((x) < (y) ? (x) : (y))

#define LOG_TAG "memtrack_sprd"

#include <log/log.h>

struct memtrack_record record_templates[] = {
    {
        .flags = MEMTRACK_FLAG_SMAPS_ACCOUNTED |
                 MEMTRACK_FLAG_PRIVATE |
                 MEMTRACK_FLAG_NONSECURE,
    },
    {
        .flags = MEMTRACK_FLAG_SMAPS_UNACCOUNTED |
                 MEMTRACK_FLAG_PRIVATE |
                 MEMTRACK_FLAG_NONSECURE,
    },
};

/*
 * Parse a line from either:
 *  - Legacy debugfs format: "<pid> 0x<hex_bytes>"
 *  - Utgard r6p0 format:
 *      "  %-25s  %-10u  %-10u  %-15u  %-15u  %-10u  %-10u"
 *      (comm, pid, mali_mem, max_mali_mem, external_mem, ump_mem, dma_mem)
 *    Wait: comm may contain spaces (up to column ~27), so scan the numeric
 *    suffix starting after the formatted 25-char comm field if present.
 */
static bool parse_mali_usage_line(const char *line, enum memtrack_type type,
                                  unsigned int *pid_out, size_t *bytes_out)
{
    unsigned long size_hex = 0;
    unsigned int pid = 0;
    unsigned long mali_mem = 0, max_mali_mem = 0, ext_mem = 0, ump_mem = 0, dma_mem = 0;

    if (sscanf(line, "%u %*[0] %*[xX] %lx", &pid, &size_hex) == 2) {
        *pid_out = pid;
        *bytes_out = (size_t)size_hex;
        return true;
    }

    if (strlen(line) > 28 &&
        sscanf(line + 27, "%u %lu %lu %lu %lu %lu",
               &pid, &mali_mem, &max_mali_mem, &ext_mem, &ump_mem, &dma_mem) == 6) {
        *pid_out = pid;
        if (type == MEMTRACK_TYPE_GL) {
            *bytes_out = (size_t)mali_mem;
        } else {
            *bytes_out = (size_t)(ext_mem + dma_mem);
        }
        return true;
    }

    return false;
}

int sprd_check_memory(pid_t pid, enum memtrack_type type,
                             struct memtrack_record *records,
                             size_t *num_records)
{
    size_t allocated_records = min(*num_records, ARRAY_SIZE(record_templates));
    FILE *fp;
    FILE *smaps_fp = NULL;
    char line[1024];
    char tmp[128];
    size_t accounted_size = 0;
    size_t unaccounted_size = 0;
    unsigned int pid_gl;
    *num_records = ARRAY_SIZE(record_templates);

    ALOGV("sprd_check_memory begin,pid:%d, type:%d, num records:%zu",
          (int)pid, type, *num_records);

    /* fastpath to return the necessary number of records */
    if (allocated_records == 0) {
        return 0;
    }

    memcpy(records, record_templates,
           sizeof(struct memtrack_record) * allocated_records);

    fp = fopen("/sys/kernel/debug/mali0/memory_usage", "r");
    if (fp == NULL) {
        fp = fopen("/sys/kernel/debug/mali/memory_usage", "r");
    }
    if (fp == NULL) {
        ALOGV("sprd_check_memory ,cant open mali file");
        return -errno;
    }

    if (type == MEMTRACK_TYPE_GL) {
        snprintf(tmp, sizeof(tmp), "/proc/%d/smaps", pid);
        smaps_fp = fopen(tmp, "r");
        if (smaps_fp == NULL) {
            ALOGV("sprd_check_memory ,can't open pid %d smaps", (int)pid);
            fclose(fp);
            return -errno;
        }
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t size = 0;

        if (!parse_mali_usage_line(line, type, &pid_gl, &size)) {
            continue;
        }
        ALOGV("sprd_check_memory read line from gl ,pid:%u, size:%zu", pid_gl, size);
        if (pid_gl != (unsigned int)pid) {
            continue;
        }

        if (type == MEMTRACK_TYPE_GL) {
            bool accounted = false;
            /*
             * We need to cross reference the user address against smaps,
             * luckily both are sorted.
             * uaddr is not provided in mali node, so ignore accounted type.
             */
            if (!accounted) {
                unaccounted_size += size;
            }
        } else if (type == MEMTRACK_TYPE_GRAPHICS) {
            unaccounted_size += size;
        }
    }

    if (allocated_records > 0) {
        records[0].size_in_bytes = accounted_size;
    }
    if (allocated_records > 1) {
        records[1].size_in_bytes = unaccounted_size;
    }

    if (smaps_fp) {
        fclose(smaps_fp);
    }
    fclose(fp);

    ALOGV("sprd_check_memory end,accounted_size:%zu,unaccounted_size:%zu",
          accounted_size, unaccounted_size);

    return 0;
}
