from volatility3.framework import interfaces, renderers, constants, objects, exceptions
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols.linux.utilities import modules as linux_utilities_modules
from volatility3.framework.objects import utility

import logging
import struct
from pathlib import Path

FTRACE_OPS_FL_ENABLED = 1 << 0

vollog = logging.getLogger(__name__)

class ExecmemScan(interfaces.plugins.PluginInterface):

    _required_framework_version = (2, 28, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel64"]
            ),
            requirements.StringRequirement(
            name="dump-dir",
            description="Directory to dump suspicious memory pages",
            optional=True
            ),
            requirements.StringRequirement(
            name="report-path",
            description="Directory to dump suspicious memory pages",
            optional=True
            )
        ]

    def dump_page(self, layer, page_addr, dump_dir, page_size=0x1000):
        data = layer.read(page_addr, page_size)
        with open(f"{dump_dir}/page_{page_addr:x}.bin", "wb") as f:
            f.write(data)

    def vmap_enum(self, kernel, layer, symtab, execmem_areas):
        
        # Get execmem_alloc() memory range
        execmem_sym = kernel.get_symbol("execmem_alloc")
        execmem_start = kernel.offset + execmem_sym.address
        execmem_end = execmem_start
        matching_symbols = False
        while not matching_symbols:
            execmem_end += 1
            matching_symbols = list(kernel.get_symbols_by_absolute_location(execmem_end))

        # Get vmap_nodes details
        vmap_nodes_sym = kernel.object_from_symbol("vmap_nodes")
        vmap_nodes_base = layer.canonicalize(vmap_nodes_sym.dereference().vol.offset)
        nr_vmap_nodes = int(kernel.object_from_symbol("nr_vmap_nodes"))
        vmap_node_size = kernel.get_type("vmap_node").size

        # Iterate over vmap_nodes array
        for i in range(nr_vmap_nodes):

            current_node_addr = vmap_nodes_base + (vmap_node_size*i)
            current_node = self.context.object(
                f"{symtab}{constants.BANG}vmap_node",
                layer_name=kernel.layer_name,
                offset=current_node_addr
            )

            areas_head = current_node.busy.head.cast("list_head")
            symbol_type = f"{symtab}{constants.BANG}vmap_area"
            for va in areas_head.to_list(symbol_type=symbol_type, member="list"):
                if va.vm and (execmem_start <= va.vm.caller <= execmem_end):
                    size = va.va_end - va.va_start
                    flags = va.vm.flags
                    entry, *_ = layer._translate_entry(va.va_start)
                    writable = bool(entry & (1 << 1))

                    if (size == 0x201000 and flags == 0x402 and not writable):
                        execmem_areas["TEXT"] += [(va.va_start,va.va_end)]

                    elif (size == 0x201000 and flags == 0x102 and not writable):
                        execmem_areas["BPF"] += [(va.va_start,va.va_end)]

                    elif (size != 0x201000 and flags == 0x102 and writable):
                        execmem_areas["MOD_DATA"] += [(va.va_start,va.va_end)]

                    elif (size != 0x201000 and flags == 0x102 and not writable):
                        execmem_areas["MOD_RODATA"] += [(va.va_start,va.va_end)]

        return


    def module_enum(self, kernel, layer, module_info):

        # Retrieve the modules iterator
        modules_list = linux_utilities_modules.Modules.list_modules(
            self.context,
            self.config["kernel"]
        )

        for module in modules_list:
            module_info["names"] += [objects.utility.array_to_string(module.name)]
            try:
                # Iterate over module memory sections
                for i in range(7): 
                    mod_mem_entry = module.mem[i]
                    mem_base = layer.canonicalize(int(mod_mem_entry.base))
                    mem_size = mod_mem_entry.size

                    if mem_base == 0 or mem_size == 0:
                        continue

                    module_info["ranges"] += [(mem_base, mem_base + mem_size)]

            except (AttributeError, ValueError):
                continue

        return

    def ftrace_enum(self, kernel, layer, ftrace_functions_info, ftrace_ops_info):

        def add_ftrace_ops(kernel, layer, ftrace_ops_info, ftrace_ops):

            traced_ips = []
            traces_all = False

            func_hash = ftrace_ops.func_hash
            filter_hash_ptr = func_hash.filter_hash
            notrace_hash_ptr = func_hash.notrace_hash
            if filter_hash_ptr and notrace_hash_ptr:
                try:
                    filter_hash = filter_hash_ptr.dereference()
                    # Ensure notrace_hash is also readable (mirrors `if (filter_hash && notrace_hash)`)
                    _ = notrace_hash_ptr.dereference()

                    is_enabled = bool(ftrace_ops.flags & FTRACE_OPS_FL_ENABLED)
                    traces_all = is_enabled and (filter_hash.count == 0)
                except exceptions.InvalidAddressException:
                    traces_all = False

            if ftrace_ops.trampoline_size > 0:
                filter_hash_addr = layer.canonicalize(int(ftrace_ops.func_hash.filter_hash))
                ftrace_hash = kernel.object(
                    "ftrace_hash",
                    offset=filter_hash_addr,
                    absolute=True
                )
                num_buckets = 1 << int(ftrace_hash.size_bits)
                buckets_addr = layer.canonicalize(int(ftrace_hash.buckets))
                bucket_size = kernel.get_type("hlist_head").size
                hlist_offset = kernel.get_type("ftrace_func_entry").relative_child_offset("hlist")
                for i in range(num_buckets):
                    head = kernel.object(
                        "hlist_head",
                        offset=buckets_addr + (bucket_size * i),
                        absolute=True
                    )
                    node_ptr = int(head.first)
                    while node_ptr != 0:
                        node_addr = layer.canonicalize(node_ptr)
                        entry = kernel.object(
                            "ftrace_func_entry",
                            offset=node_addr - hlist_offset,
                            absolute=True
                        )
                        traced_ips += [entry.ip]

                        node = kernel.object("hlist_node", offset=node_addr, absolute=True)
                        node_ptr = int(node.next)

            ops = {
                "address":         ftrace_ops,
                "callback":        ftrace_ops.func,
                "trampoline":      ftrace_ops.trampoline,
                "trampoline_size": ftrace_ops.trampoline_size,
                "direct_call":     ftrace_ops.direct_call,
                "flags":           ftrace_ops.flags,
                "traces_all":      traces_all,
                "traced_ips":      traced_ips
            }
            is_duplicate = any(
                all(existing_op[k] == v for k, v in ops.items() if k != "address")
                for existing_op in ftrace_ops_info
            )
            if not is_duplicate:
                ftrace_ops_info += [ops]


        # 1. Get all ftrace_ops from ftrace_ops_list
        current_ops = kernel.object_from_symbol("ftrace_ops_list")
        ftrace_list_end = kernel.object_from_symbol("ftrace_list_end")

        if current_ops.next != ftrace_list_end.vol.offset:
            while current_ops != 0:
                add_ftrace_ops(kernel, layer, ftrace_ops_info, current_ops)
                current_ops = current_ops.next

        # 2. Get all ftrace_ops from ftrace_ops_trampoline_list
        trampoline_list_sym = kernel.get_symbol("ftrace_ops_trampoline_list")
        trampoline_list_head = kernel.object(
            object_type="list_head",
            offset=trampoline_list_sym.address,
        )
        ftrace_ops_type_name = f"{kernel.symbol_table_name}!ftrace_ops"
        try:
            for ftrace_ops in trampoline_list_head.to_list(
                    symbol_type=ftrace_ops_type_name,
                    member="list",
            ):
                add_ftrace_ops(kernel, layer, ftrace_ops_info, ftrace_ops)
        except exceptions.InvalidAddressException:
            pass

        # 3. Populate ftrace_functions_info
        for ftrace_ops in ftrace_ops_info:
            for ip in ftrace_ops['traced_ips']:
                if any(tf.get("ip") == ip for tf in ftrace_functions_info):
                    continue

                isf_ip = ip & 0xFFFFFFFFFFFF

                traced_function = {
                    "ip": ip,
                    "name": self._sym(kernel, isf_ip)
                }
                ftrace_functions_info += [traced_function]

        return

    def kprobe_enum(self, kernel, layer, symtab, kprobe_info):
        # static struct hlist_head kprobe_table[KPROBE_TABLE_SIZE];
        kprobe_table = kernel.object_from_symbol("kprobe_table")
        hlist_offset = kernel.get_type("kprobe").relative_child_offset("hlist")
        list_offset = kernel.get_type("kprobe").relative_child_offset("list")
        krp_offset = kernel.get_type("kretprobe").relative_child_offset("kp")

        aggr_addr = (
            kernel.offset + kernel.get_symbol("aggr_pre_handler").address
            if kernel.has_symbol("aggr_pre_handler")
            else 0
        )
        kret_addr = (
            kernel.offset + kernel.get_symbol("pre_handler_kretprobe").address
            if kernel.has_symbol("pre_handler_kretprobe")
            else 0
        )

        probes = []

        # 1. Walk kprobe_table buckets (hlist)
        for head in kprobe_table:
            node_ptr = int(head.first)
            while node_ptr != 0:
                node_addr = layer.canonicalize(node_ptr)
                kp = kernel.object("kprobe", offset=node_addr - hlist_offset, absolute=True)

                # 2. Unpack aggregator list_head if multiple probes share an address
                if int(kp.pre_handler) == aggr_addr:
                    head_addr = layer.canonicalize(int(kp.list.vol.offset))
                    curr_ptr = int(kp.list.next)
                    while curr_ptr != 0 and layer.canonicalize(curr_ptr) != head_addr:
                        curr_addr = layer.canonicalize(curr_ptr)
                        probes.append(
                            kernel.object("kprobe", offset=curr_addr - list_offset, absolute=True)
                        )
                        curr_node = kernel.object("list_head", offset=curr_addr, absolute=True)
                        curr_ptr = int(curr_node.next)
                else:
                    probes.append(kp)

                node = kernel.object("hlist_node", offset=node_addr, absolute=True)
                node_ptr = int(node.next)

        # 3. Resolve symbols & detect kretprobes
        for kp in probes:
            probe_type = "kprobe"
            pre_addr = int(kp.pre_handler)
            ret_sym = "-"

            if pre_addr == kret_addr:
                probe_type = "kretprobe"
                krp = kernel.object(
                    "kretprobe",
                    offset=layer.canonicalize(int(kp.vol.offset)) - krp_offset,
                    absolute=True,
                )
                pre_addr = int(krp.entry_handler)
                ret_sym = self._sym(kernel, int(krp.handler))

            kprobe = {
                "type": probe_type,
                "probed_func_ip": layer.canonicalize(int(kp.addr)),
                "probed_func_name": self._sym(kernel, int(kp.addr)),
                "offset": int(kp.offset),
                "pre_handler": layer.canonicalize(int(kp.pre_handler)),
                "post_handler": layer.canonicalize(int(kp.post_handler))
            }
            kprobe_info += [kprobe]

    def bpf_enum(self, kernel, layer):

        bpf_prog_addresses = []
        bpf_prog_count     = 0
        
        prog_idr = kernel.object_from_symbol("prog_idr")
        for prog_addr in prog_idr.get_entries():
            prog_addr = layer.canonicalize(prog_addr)
            bpf_prog = kernel.object(
                    "bpf_prog",
                    offset=prog_addr,
                    absolute=True
            )
            bpf_func_start = layer.canonicalize(int(bpf_prog.bpf_func))
            """
            bpf_func_end   = bpf_func_start + bpf_prog.jited_len
            aux = bpf_prog.aux

            name = bpf_prog.aux.ksym.name
            name = name.cast(
                    "string",
                    max_length=512
                    )
            """

            bpf_prog_addresses += [bpf_func_start]
            bpf_prog_count += 1

        return bpf_prog_addresses, bpf_prog_count

    def es_classify(self, layer, execmem_areas, module_info, ftrace_ops_info, kprobe_info, suspicious_pages):

        # classify TEXT areas
        for area in execmem_areas["TEXT"]:
            for page in range(area[0], area[1], 0x1000):

                # invalid page
                if not layer.is_valid(page, length=0x1000):
                    continue

                # belongs to module
                if any(page in range(r[0], r[1]) for r in module_info["ranges"]):
                    continue

                # belongs to ftrace
                if any(
                    (page <= op["callback"] < (page+0x1000))
                    or (page <= op["direct_call"] < (page+0x1000))
                    or (page < op["trampoline"] + op["trampoline_size"] and op["trampoline"] < (page+0x1000))
                    for op in ftrace_ops_info
                ):
                    continue

                # belongs to kprobe
                if any(
                    (page <= kp["pre_handler"] < (page+0x1000))
                    or (page <= kp["post_handler"] < (page+0x1000))
                    for kp in kprobe_info
                ):
                    continue

                # full of 0xCC
                if layer.read(page, 0x1000) == b"\xcc" * 0x1000:
                    continue

                suspicious_pages["TEXT"] += [page]
                suspicious_pages["count"] += 1
            continue

        # classify BPF areas
        for area in execmem_areas["BPF"]:
            # TBD
            break

        # classify MOD_DATA areas
        for area in execmem_areas["MOD_DATA"]:
            for page in range(area[0], area[1], 0x1000):
                # invalid page
                if not layer.is_valid(page, length=0x1000):
                    continue
                if all(page not in range(r[0], r[1]) for r in module_info["ranges"]):
                    suspicious_pages["MOD_DATA"] += [page]
                    suspicious_pages["count"] += 1

        # classify MOD_RODATA areas
        for area in execmem_areas["MOD_RODATA"]:
            for page in range(area[0], area[1], 0x1000):
                # invalid page
                if not layer.is_valid(page, length=0x1000):
                    continue
                if all(page not in range(r[0], r[1]) for r in module_info["ranges"]):
                    suspicious_pages["MOD_RODATA"] += [page]
                    suspicious_pages["count"] += 1

        return

    def es_report(self, layer, module_info, ftrace_functions_info, ftrace_ops_info, kprobe_info, suspicious_pages):

        report = []
        report += ["=== LOADED MODULES ==="]
        report += [', '.join(module_info['names'])]

        report += [""]
        report += ["=== TRACED FUNCTIONS ==="]
        for tf in ftrace_functions_info:
            report += [f"{tf['name']} ip={hex(tf['ip'])}"]
            op_count = 0
            for op in ftrace_ops_info:
                if tf['ip'] in op['traced_ips']:
                    report += [f"  callback[{op_count}]={hex(op['callback'])}"]
                    report += [f"  trampoline[{op_count}]={hex(op['trampoline'])} size={op['trampoline_size']}"]
                    if op['direct_call']:
                        report += [f"  direct_call[{op_count}]={hex(op['direct_call'])}"]
                    op_count += 1

        report += [""]
        report += ["=== PROBED FUNCTIONS ==="]
        for kp in kprobe_info:
            report += [f"{kp['probed_func_name']} ip={hex(kp['probed_func_ip'])}+{hex(kp['offset'])}"]
            report += [f"  type={kp['type']}"]
            report += [f"  pre_handler={hex(kp['pre_handler'])}"]
            report += [f"  post_handler={hex(kp['post_handler'])}"]
        
        report += [""]
        report += ["=== SUSPICIOUS PAGES ==="]
        for page in suspicious_pages["TEXT"]:
            report += [f"TEXT         {hex(page)}"]
        for page in suspicious_pages["BPF"]:
            report += [f"BPF          {hex(page)}"]
        for page in suspicious_pages["MOD_DATA"]:
            report += [f"MOD_DATA     {hex(page)}"]
        for page in suspicious_pages["MOD_RODATA"]:
            report += [f"MOD_RODATA   {hex(page)}"]

        # write report
        report_path = self.config.get("report-path") or "/tmp/execmem_scan_report.txt"
        with open(report_path, 'w') as f:
            f.write('\n'.join(report))

        # dump suspicious pages
        if suspicious_pages["count"] > 0:
            dump_dir = self.config.get("dump-dir", None)
            if dump_dir:
                Path(dump_dir).mkdir(parents=True, exist_ok=True)
                for page in suspicious_pages["TEXT"]:
                    self.dump_page(layer, page, dump_dir)
                for page in suspicious_pages["BPF"]:
                    self.dump_page(layer, page, dump_dir)
                for page in suspicious_pages["MOD_DATA"]:
                    self.dump_page(layer, page, dump_dir)
                for page in suspicious_pages["MOD_RODATA"]:
                    self.dump_page(layer, page, dump_dir)

        return

    def _generator(self):

        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]
        symtab = kernel.symbol_table_name

        execmem_areas = {
            "TEXT":       [],
            "BPF":        [],
            "MOD_DATA":   [],
            "MOD_RODATA": []
        }

        module_info = {
            "names":  [],
            "ranges": []
        }

        ftrace_functions_info = []
        ftrace_ops_info = []

        kprobe_info = []

        suspicious_pages = {
            "TEXT":       [],
            "BPF":        [],
            "MOD_DATA":   [],
            "MOD_RODATA": [],
            "count":      0
        }
        
        vollog.info("[execmem_scan] starting scan")

        self.vmap_enum(kernel, layer, symtab, execmem_areas)
        vollog.info("[execmem_scan] vmap_enum completed")

        self.module_enum(kernel, layer, module_info)
        yield (0, (str(len(module_info['names'])), "loaded modules"))
        vollog.info("[execmem_scan] module_enum completed")

        self.ftrace_enum(kernel, layer, ftrace_functions_info, ftrace_ops_info)
        yield (0, (str(len(ftrace_functions_info)), "traced functions"))
        vollog.info("[execmem_scan] ftrace_enum completed")

        self.kprobe_enum(kernel, layer, symtab, kprobe_info)
        yield (0, (str(len(kprobe_info)), "probed functions"))
        vollog.info("[execmem_scan] kprobe_enum completed")

        # self.bpf_enum()
        # vollog.info("[execmem_scan] bpf_enum completed")

        self.es_classify(layer, execmem_areas, module_info, ftrace_ops_info, kprobe_info, suspicious_pages)
        yield (0, (str(suspicious_pages["count"]), "suspicious pages"))
        yield (1, (str(len(suspicious_pages["TEXT"])), "suspicious TEXT pages"))
        yield (1, (str(len(suspicious_pages["BPF"])), "suspicious BPF pages"))
        yield (1, (str(len(suspicious_pages["MOD_DATA"])), "suspicious MOD_DATA pages"))
        yield (1, (str(len(suspicious_pages["MOD_RODATA"])), "suspicious MOD_RODATA pages"))
        vollog.info("[execmem_scan] es_classify completed")
        
        self.es_report(layer, module_info, ftrace_functions_info, ftrace_ops_info, kprobe_info, suspicious_pages)
        vollog.info("[execmem_scan] es_report completed")

        vollog.info("[execmem_scan] scan_completed")


    def run(self):
        return renderers.TreeGrid(
        [
            ("Count", str),
            ("Object", str)
        ],
        self._generator()
    )
