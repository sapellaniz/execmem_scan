#ifndef EXECMEM_KPROBE_ENUM_H
#define EXECMEM_KPROBE_ENUM_H

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/kallsyms.h>
#include <linux/hashtable.h>
#include <linux/rcupdate.h>
#include <linux/preempt.h>

#include "common.h"

#define KPROBE_HASH_BITS  6
#define KPROBE_TABLE_SIZE (1 << KPROBE_HASH_BITS)

struct kprobe_info {
    unsigned long type;

    unsigned long probed_func_ip;
    char *probed_func_name;

    unsigned long offset;

    unsigned long pre_handler;
    unsigned long post_handler;
};

struct kprobe_info_array {
    struct kprobe_info *kprobes;
    unsigned int count;
};

/* Function declarations */
int kprobe_enum(struct kprobe_info_array *result);
void free_kprobe_info(struct kprobe_info_array *result);

#endif
