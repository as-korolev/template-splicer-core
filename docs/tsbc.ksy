meta:
  id: tsbc
  title: Template Splicer Bytecode (TSBC)
  file-extension: tsbc
  endian: le

seq:
  - id: header
    type: header_section

  - id: string_arena
    size: header.padded_arena_len
    if: not header.is_external_arena

  - id: literal_types
    type: literal_type_entry
    repeat: expr
    repeat-expr: header.literal_type_count
    if: not header.is_external_arena

  - id: arena_offsets
    type: s4
    repeat: expr
    repeat-expr: header.literal_count + header.symbol_count + 1
    if: not header.is_external_arena

  - id: symbol_hashes
    type: u8
    repeat: expr
    repeat-expr: header.symbol_count
    if: not header.is_external_arena

  - id: func_imports
    type: func_import_entry
    repeat: expr
    repeat-expr: header.func_import_count
    if: not header.is_external_imports

  - id: bytecode
    size: header.bytecode_int_len * 4
    type: bytecode_section

  - id: debug_info
    type: debug_section
    if: header.has_debug_info

types:
  header_section:
    seq:
      - id: magic
        contents: "TSBC"
      - id: major_version
        type: u1
      - id: minor_version
        type: u1
      - id: flags
        type: u2
      - id: max_stack_depth
        type: u2
      - id: max_local_count
        type: u2
      - id: max_cache_count
        type: u2
      - id: max_loop_depth
        type: u2
      - id: literal_count
        type: u2
      - id: symbol_count
        type: u2
      - id: func_import_count
        type: u2
      - id: literal_type_count
        type: u2
      - id: source_checksum
        type: u4
      - id: source_byte_length
        type: u4
      - id: padded_arena_len
        type: u4
      - id: bytecode_int_len
        type: u4
    instances:
      has_debug_info:
        value: (flags & 0x01) != 0
      is_external_arena:
        value: (flags & 0x02) != 0
      is_external_imports:
        value: (flags & 0x04) != 0

  literal_type_entry:
    seq:
      - id: type_tag
        type: u2
        enum: literal_type
      - id: start_literal_id
        type: u2

  func_import_entry:
    to-string: function_name
    seq:
      - id: name_symbol_id
        type: s4
      - id: used_arity_mask
        type: u4
      - id: required_major
        type: u2
      - id: required_min_minor
        type: u2
    instances:
      arena_idx:
        value: _root.header.literal_count + name_symbol_id
        if: not _root.header.is_external_arena
      function_name:
        io: _root._io
        pos: sizeof<header_section> + _root.arena_offsets[arena_idx]
        size: _root.arena_offsets[arena_idx + 1] - _root.arena_offsets[arena_idx]
        type: str
        encoding: UTF-8
        if: not _root.header.is_external_arena

  bytecode_section:
    seq:
      - id: instructions
        type: instruction
        repeat: eos

  instruction:
    seq:
      - id: opcode
        type: u1
        enum: core_op
      - id: meta
        type: u1
      - id: aux
        type: u2
      - id: args
        type:
          switch-on: opcode
          cases:
            # --- 0 доп. слов ---
            'core_op::nop': empty_args
            'core_op::get_index': empty_args
            'core_op::push_null': empty_args
            'core_op::push_bool': empty_args
            'core_op::dup': empty_args
            'core_op::pop': empty_args
            'core_op::add': empty_args
            'core_op::sub': empty_args
            'core_op::mul': empty_args
            'core_op::div': empty_args
            'core_op::mod': empty_args
            'core_op::neg': empty_args
            'core_op::eq': empty_args
            'core_op::neq': empty_args
            'core_op::gt': empty_args
            'core_op::lt': empty_args
            'core_op::gte': empty_args
            'core_op::lte': empty_args
            'core_op::dup_x1': empty_args
            'core_op::swap': empty_args

            # --- 0 доп. слов (+[literalId] при REGEX_MATCH 0x20) ---
            'core_op::not': falsy_unary_arg
            'core_op::to_bool': falsy_unary_arg

            # --- 0 доп. слов (+1 wide при aux == 0xFFFF) ---
            'core_op::push_local': local_id_arg
            'core_op::store_local': local_id_arg
            'core_op::push_literal': literal_id_arg
            'core_op::jump_if_not_null_peek': target_ip_arg
            'core_op::loop_next': target_ip_arg

            # --- Многорежимный PUSH_INT (meta: 0=int16, 1=int32, 2=int64) ---
            'core_op::push_int': push_int_arg

            # --- Многорежимный PUSH_DECIMAL (meta: 0=literal, 1=int32, 2=int64) ---
            'core_op::push_decimal': push_decimal_arg

            # --- 0 доп. слов (+1 wide при aux == 0xFFFF, +[literalId] при 0x20) ---
            'core_op::jump_if_false_peek': falsy_peek_arg
            'core_op::jump_if_true_peek': falsy_peek_arg

            # --- 0 доп. слов (+[spanStart, [extSpanLength]] при FLAG_SPLICE_SKIP 0x01) ---
            'core_op::splice_raw': splice_raw_arg

            # --- 0 доп. слов (+[spanStart, spanLength] при FLAG_SPLICE_SKIP 0x01, +1 wide при aux == 0xFFFF) ---
            'core_op::splice_literal': splice_literal_arg

            # --- Доступ к полям (uncached: 0 слов + [extSymbolId]; cached: symbolId + [extCacheId]) ---
            'core_op::get_field': get_field_arg

            # --- 1 доп. слово (+1 wide при aux == 0xFFFF) ---
            'core_op::stream_skip': span_arg
            'core_op::jump': jump_arg
            'core_op::loop_break': jump_arg

            # --- 1 доп. слово (+[literalId] при 0x20, +1 wide при aux == 0xFFFF) ---
            'core_op::jump_if_false': jump_if_false_arg

            # --- 1 доп. слово (+[cacheId] при FLAG_CACHED 0x01) ---
            'core_op::call_func': call_func_arg

            # --- 2 доп. слова ---
            'core_op::push_double': i64_split_arg

            # --- 3 доп. слова (+1 wide при aux == 0xFFFF) ---
            'core_op::loop_init': loop_init_arg

            # --- Внешние расширения (128..255): количество слов лежит в aux ---
            _: ext_op_args

  empty_args: {}

  falsy_unary_arg:
    seq:
      - id: literal_id
        type: u4
        if: (_parent.meta & 0x20) != 0

  local_id_arg:
    seq:
      - id: ext_local_id
        type: u4
        if: _parent.aux == 0xffff

  literal_id_arg:
    to-string: literal_value
    seq:
      - id: ext_literal_id
        type: u4
        if: _parent.aux == 0xffff
    instances:
      resolved_literal_id:
        value: '_parent.aux == 0xffff ? ext_literal_id : _parent.aux'
      literal_value:
        io: _root._io
        pos: sizeof<header_section> + _root.arena_offsets[resolved_literal_id]
        size: _root.arena_offsets[resolved_literal_id + 1] - _root.arena_offsets[resolved_literal_id]
        type: str
        encoding: UTF-8
        if: not _root.header.is_external_env

  push_int_arg:
    seq:
      - id: val32
        type: s4
        if: _parent.meta == 0x01
      - id: hi
        type: u4
        if: _parent.meta == 0x02
      - id: lo
        type: u4
        if: _parent.meta == 0x02

  push_decimal_arg:
    seq:
      - id: ext_literal_id
        type: u4
        if: _parent.meta == 0x00 and _parent.aux == 0xffff
      - id: unscaled_int32
        type: s4
        if: _parent.meta == 0x01
      - id: hi
        type: u4
        if: _parent.meta == 0x02
      - id: lo
        type: u4
        if: _parent.meta == 0x02

  target_ip_arg:
    seq:
      - id: ext_target_ip
        type: u4
        if: _parent.aux == 0xffff

  falsy_peek_arg:
    seq:
      - id: ext_target_ip
        type: u4
        if: _parent.aux == 0xffff
      - id: literal_id
        type: u4
        if: (_parent.meta & 0x20) != 0

  i64_split_arg:
    seq:
      - id: hi
        type: u4
      - id: lo
        type: u4

  span_arg:
    seq:
      - id: span_start
        type: u4
      - id: ext_span_length
        type: u4
        if: _parent.aux == 0xffff

  jump_arg:
    seq:
      - id: target_byte
        type: u4
      - id: ext_target_ip
        type: u4
        if: _parent.aux == 0xffff

  jump_if_false_arg:
    seq:
      - id: target_byte
        type: u4
      - id: ext_target_ip
        type: u4
        if: _parent.aux == 0xffff
      - id: literal_id
        type: u4
        if: (_parent.meta & 0x20) != 0

  get_field_arg:
    to-string: field_name
    seq:
      - id: ext_symbol_id
        type: u4
        if: (_parent.meta & 0x01) == 0 and _parent.aux == 0xffff
      - id: symbol_id_cached
        type: u4
        if: (_parent.meta & 0x01) != 0
      - id: ext_cache_id
        type: u4
        if: (_parent.meta & 0x01) != 0 and _parent.aux == 0xffff
    instances:
      resolved_symbol_id:
        value: '(_parent.meta & 0x01) != 0 ? symbol_id_cached : (_parent.aux == 0xffff ? ext_symbol_id : _parent.aux)'
      arena_idx:
        value: _root.header.literal_count + resolved_symbol_id
        if: not _root.header.is_external_env
      field_name:
        io: _root._io
        pos: sizeof<header_section> + _root.arena_offsets[arena_idx]
        size: _root.arena_offsets[arena_idx + 1] - _root.arena_offsets[arena_idx]
        type: str
        encoding: UTF-8
        if: not _root.header.is_external_env

  call_func_arg:
    seq:
      - id: import_id
        type: u4
      - id: cache_id
        type: u4
        if: (_parent.meta & 0x01) != 0

  loop_init_arg:
    seq:
      - id: span_start
        type: u4
      - id: span_length
        type: u4
      - id: local_id
        type: u4
      - id: ext_target_ip
        type: u4
        if: _parent.aux == 0xffff

  splice_raw_arg:
    seq:
      - id: span_start
        type: u4
        if: (_parent.meta & 0x01) != 0
      - id: ext_span_length
        type: u4
        if: (_parent.meta & 0x01) != 0 and _parent.aux == 0xffff

  splice_literal_arg:
    seq:
      - id: span_start
        type: u4
        if: (_parent.meta & 0x01) != 0
      - id: span_length
        type: u4
        if: (_parent.meta & 0x01) != 0
      - id: ext_literal_id
        type: u4
        if: _parent.aux == 0xffff

  ext_op_args:
    seq:
      - id: args
        type: s4
        repeat: expr
        repeat-expr: _parent.aux

  debug_section:
    seq:
      - id: entry_count
        type: u4
      - id: entries
        type: debug_entry
        repeat: expr
        repeat-expr: entry_count

  debug_entry:
    seq:
      - id: ip_start
        type: u4
      - id: source_offset
        type: u4
      - id: line
        type: u2
      - id: column
        type: u2

enums:
  header_flag:
    0x01: has_debug_info
    0x02: external_arena
    0x04: external_imports

  literal_type:
    0: raw
    1: string
    2: big_decimal
    3: regex
    4: local_date
    5: local_date_time
    6: instant

  core_op:
    0x01: nop
    0x02: get_field
    0x03: get_index
    0x04: push_local
    0x05: store_local
    0x06: push_int
    0x07: push_double
    0x08: push_bool
    0x09: push_null
    0x0A: push_literal
    0x0B: push_decimal
    0x0C: dup_x1
    0x0D: swap
    0x0E: dup
    0x0F: pop
    0x10: add
    0x11: sub
    0x12: mul
    0x13: div
    0x14: mod
    0x15: neg
    0x16: eq
    0x17: neq
    0x18: gt
    0x19: lt
    0x1A: gte
    0x1B: lte
    0x1C: not
    0x1D: to_bool
    0x20: stream_skip
    0x21: jump
    0x22: jump_if_false
    0x23: jump_if_false_peek
    0x24: jump_if_true_peek
    0x25: jump_if_not_null_peek
    0x26: loop_init
    0x27: loop_next
    0x28: loop_break
    0x30: splice_raw
    0x31: splice_literal
    0x32: call_func

  access_flag:
    0x01: cached
    0x02: null_safe
    0x04: missing_safe

  loop_flag:
    0x01: has_key
    0x02: null_safe
    0x04: has_size

  decimal_mode:
    0x00: literal
    0x01: scaled_int32
    0x02: scaled_int64

  int_mode:
    0x00: int16
    0x01: int32
    0x02: int64

  falsy_flag:
    0x01: null
    0x02: zero_number
    0x04: empty_string
    0x08: blank_string
    0x10: empty_container
    0x20: regex_match

  splice_flag:
      0x01: skip
      0x02: null_safe