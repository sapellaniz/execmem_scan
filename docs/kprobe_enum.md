# kprobe_enum

Kprobes is a Linux kernel instrumentation framework that allows kernel functions or instructions to be dynamically monitored without modifying the kernel source code.

It enables instrumentation at specific kernel code addresses, allowing a handler to be executed when the instrumented instruction is reached. This is commonly used for debugging, performance analysis, tracing, and security monitoring.

Rootkits may abuse kprobe-related functionality to hook kernel functions, modify execution flow, intercept operations, or evade security monitoring.

`execmem_scan` analyzes memory associated with kprobe to identify potentially suspicious executable regions and provides information about the functions currently being probed and the handlers associated with them.

## Types of kprobes

- Kprobe: The standard probe type. It instruments a specific instruction address and can execute a `pre_handler` before the instruction and a `post_handler` after it.

- Kretprobe: A return probe that instruments function returns. It executes a handler when the instrumented function returns, allowing inspection of its return value and execution context.

## kprobe structure

The main structure representing a standard kprobe is `struct kprobe`. Some of its relevant fields are:

| Field | Description |
|---|---|
| `hlist` | Hash-list node used to link the kprobe into its corresponding `kprobe_table` bucket. |
| `list` | List node used for multi-handler support. It links probes registered at the same address to an aggregated kprobe. |
| `addr` | Address of the instruction being instrumented. |
| `symbol_name` | Optional name of the kernel symbol containing the probe point. |
| `offset` | Offset from the specified symbol where the probe is installed. |
| `pre_handler` | Callback executed immediately before the probed instruction. |
| `post_handler` | Callback executed after the probed instruction has executed. |
| `opcode` | Original opcode saved before it is replaced by a breakpoint in the traditional Kprobe implementation. |
| `flags` | Internal status and configuration flags, including whether the probe uses ftrace. |

**Important:** The `post_handler` does not execute after the entire function has completed. It executes after the probed instruction has executed. For a probe installed at a function's entry point, this means after the first instruction, not after the function returns.

## Kprobe Enumeration in execmem_scan

The set of registered kprobes is maintained in the `kprobe_table` hash table, defined in `kernel/kprobes.c`. Each bucket contains a linked list of `struct kprobe` entries, indexed using a hash of the probe address.

Each `struct kprobe` contains two list references:

- `hlist`: Links the probe into its corresponding hash table bucket.
- `list`: Supports multiple probes registered at the same address. When multiple probes share an address, the kernel creates an aggregated probe that maintains a list of the individual probes.

The structure also contains the name of the symbol being instrumented (`symbol_name`), the offset into that symbol (`offset`), and the resolved instruction address (`addr`). Additionally, it stores the callback pointers for the `pre_handler` and `post_handler`, which are executed before and after the probed instruction, respectively.

Importantly, the post-handler of a registered kprobe does not execute after the entire function has completed, but rather after the probed instruction has executed. For probes placed at function entry, this means after the first instruction of the function.

`execmem_scan` enumerates `kprobe_table` to retrieve registered probes and identify their associated executable memory addresses.

## CONFIG_KPROBES_ON_FTRACE

`CONFIG_KPROBES_ON_FTRACE` enables the integration of Kprobes with the ftrace infrastructure.

Traditionally, Kprobes instruments an instruction by replacing it with a breakpoint instruction. When execution reaches that address, the CPU generates an exception, allowing the Kprobes subsystem to execute the registered handlers.

With `CONFIG_KPROBES_ON_FTRACE`, the kernel can instead use ftrace to implement probes at supported function-entry locations. This avoids generating a breakpoint exception for every probe hit, significantly reducing the overhead of executing kprobes.

## References

- [Linux kernel – include/linux/kprobes.h](https://github.com/torvalds/linux/blob/master/include/linux/kprobes.h)
- [Linux kernel – kernel/kprobes.c](https://github.com/torvalds/linux/blob/master/kernel/kprobes.c)
- [Linux kernel – arch/Kconfig](https://github.com/torvalds/linux/blob/master/arch/Kconfig)
- [Black Hat USA 2021: Fixing a Memory Forensics Blind Spot: Linux Kernel Tracing](https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Fixing-A-Memory-Forensics-Blind-Spot-Linux-Kernel-Tracing-wp.pdf)
