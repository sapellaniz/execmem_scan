#include "kprobe_enum.h"

static void kprobe_info_populate(
    struct kprobe_info *info,
    struct kprobe *kp,
    unsigned long kretprobe_handler_addr)
{
    unsigned long addr = (unsigned long)kp->addr;

    memset(info, 0, sizeof(*info));

    info->probed_func_ip = addr;
    info->offset = kp->offset;

    info->pre_handler = (unsigned long)kp->pre_handler;
    info->post_handler = (unsigned long)kp->post_handler;

    if (info->pre_handler == kretprobe_handler_addr)
	info->type = 1; // kretprobe
    else
	info->type = 0; // regular kprobe
    
    if (kp->symbol_name)
	info->probed_func_name = kp->symbol_name;
    else
	info->probed_func_name = resolve_symbol_name(addr);
}

static int kprobe_info_array_add(
    struct kprobe_info_array *array,
    struct kprobe_info *info)
{
    struct kprobe_info *new_kprobes;

    new_kprobes = krealloc_array(
        array->kprobes,
        array->count + 1,
        sizeof(struct kprobe_info),
        GFP_KERNEL
    );

    if (!new_kprobes)
        return -ENOMEM;

    array->kprobes = new_kprobes;
    array->kprobes[array->count] = *info;
    array->count++;

    return 0;
}

int kprobe_enum(struct kprobe_info_array *result)
{
    struct hlist_head *table;
    struct hlist_head *head;
    struct kprobe *kp;
    struct kprobe *child;
    struct mutex *kprobe_mutex_ptr;
    unsigned long kretprobe_handler_addr;
    unsigned long table_addr;
    unsigned long mutex_addr;
    unsigned int i;
    int ret;

    memset(result, 0, sizeof(*result));

    // Resolve kernel symbols
    table_addr = resolve_symbol("kprobe_table");
    mutex_addr = resolve_symbol("kprobe_mutex");
    kretprobe_handler_addr = resolve_symbol("pre_handler_kretprobe");
    if (!table_addr || !mutex_addr || !kretprobe_handler_addr) {
        pr_err("[execmem_scan] Unable to resolve kprobe_table or kprobe_mutex\n");
        return -ENOENT;
    }

    table = (struct hlist_head *)table_addr;
    kprobe_mutex_ptr = (struct mutex *)mutex_addr;

    mutex_lock(kprobe_mutex_ptr);

    for (i = 0; i < KPROBE_TABLE_SIZE; i++) {

	head = &table[i];

	hlist_for_each_entry(kp, head, hlist) {

	    if (!list_empty(&kp->list)) {

		// Aggregated kprobe
		list_for_each_entry(child, &kp->list, list) {

		    struct kprobe_info info;
		    kprobe_info_populate(&info, child, kretprobe_handler_addr);
		    ret = kprobe_info_array_add(result, &info);
		    if (ret)
			goto out;
		}
	    } else {

		// Regular kprobe
		struct kprobe_info info;
		kprobe_info_populate(&info, kp, kretprobe_handler_addr);
		ret = kprobe_info_array_add(result, &info);
		if (ret)
		    goto out;
	    }
	}
    }

out:
    mutex_unlock(kprobe_mutex_ptr);
    if (ret) {
	free_kprobe_info(result);
	return ret;
    }

    return 0;
}

void free_kprobe_info(struct kprobe_info_array *result)
{
    for (int i = 0; i < result->count; i++)
	kfree(result->kprobes[i].probed_func_name);

    kfree(result->kprobes);
    memset(result, 0, sizeof(*result));
}
