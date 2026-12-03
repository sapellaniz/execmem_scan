#include "common.h"

static kallsyms_lookup_name_t lookup_name;

unsigned long resolve_symbol(const char *name)
{
    struct kprobe kp = {
        .symbol_name = "kallsyms_lookup_name",
    };

    unsigned long addr;

    if (!lookup_name) {
        if (register_kprobe(&kp))
            return 0;

        lookup_name = (kallsyms_lookup_name_t)kp.addr;
        unregister_kprobe(&kp);
    }

    addr = lookup_name(name);

    return addr;
}

char *resolve_symbol_name(unsigned long ip)
{
    kallsyms_lookup_fn lookup;
    char namebuf[KSYM_NAME_LEN];
    char *modname = NULL;
    char *name;
    unsigned long symbolsize = 0;
    unsigned long offset = 0;

    lookup = (kallsyms_lookup_fn)resolve_symbol("kallsyms_lookup");

    if (!lookup)
        return NULL;

    name = lookup(ip, &symbolsize, &offset, &modname, namebuf);

    if (!name)
        return NULL;

    return kstrdup(name, GFP_KERNEL);
}
