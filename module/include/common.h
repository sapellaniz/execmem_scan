#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/kprobes.h>

typedef unsigned long (*kallsyms_lookup_name_t)(const char *);

typedef char *(*kallsyms_lookup_fn)(
    unsigned long addr,
    unsigned long *symbolsize,
    unsigned long *offset,
    char **modname,
    char *name
);

/* Function declarations */
unsigned long resolve_symbol(const char *name);
char *resolve_symbol_name(unsigned long ip);
