# TSBC (Template Splicer Bytecode) Specification v1.0

`TSBC` is a compact, 8-byte aligned, little-endian binary bytecode format for streaming template splicing and stack-based expression evaluation.

## 1. Binary Layout

All multi-byte integers are stored in **Little-Endian** byte order.

### 1.1 Header (40 bytes)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `uint32` | `magic` | Magic bytes `0x54534243` (`"TSBC"` in ASCII) |
| `0x04` | 1 | `uint8` | `majorVersion` | Breaking format version (`1`) |
| `0x05` | 1 | `uint8` | `minorVersion` | Backward-compatible feature version (`0`) |
| `0x06` | 2 | `uint16` | `flags` | Bitmask: `0x01` = `HAS_DEBUG_INFO`, `0x02` = `EXTERNAL_ARENA`, `0x04` = `EXTERNAL_IMPORTS` |
| `0x08` | 2 | `uint16` | `maxStackDepth` | Maximum operand stack depth required for execution |
| `0x0A` | 2 | `uint16` | `maxLocalCount` | Number of local variable slots (`localId 0` = root context `$`) |
| `0x0C` | 2 | `uint16` | `maxCacheCount` | Number of inline cache entries for property/function calls |
| `0x0E` | 2 | `uint16` | `maxLoopDepth` | Maximum nesting depth of `FOR` loops |
| `0x10` | 2 | `uint16` | `literalCount` | Total number of constant pool literals (`0` if `EXTERNAL_ARENA` is set) |
| `0x12` | 2 | `uint16` | `symbolCount` | Number of identifier symbols (`0` if `EXTERNAL_ARENA` is set) |
| `0x14` | 2 | `uint16` | `funcImportCount` | Number of imported functions (`0` if `EXTERNAL_IMPORTS` is set) |
| `0x16` | 2 | `uint16` | `literalTypeCount` | Number of constant pool type range entries (`0` if `EXTERNAL_ARENA` is set) |
| `0x18` | 4 | `uint32` | `sourceChecksum` | CRC32 checksum of the normalized source template |
| `0x1C` | 4 | `uint32` | `sourceByteLength` | Exact byte length of the normalized source template |
| `0x20` | 4 | `uint32` | `paddedArenaLen` | Byte length of String Arena padded to 8-byte boundary |
| `0x24` | 4 | `uint32` | `bytecodeIntLen` | Number of 32-bit `int` words in the Bytecode section |

### 1.2 String & Symbol Arena Sections (omitted if `FLAG_EXTERNAL_ARENA` is set)

1. **String Arena (`paddedArenaLen` bytes):** Raw UTF-8 bytes of all constant pool literals (`0 .. literalCount - 1`, grouped by `literalType`) followed by all symbols (`literalCount .. literalCount + symbolCount - 1`), concatenated without delimiters and zero-padded to a multiple of 8 bytes.
2. **Literal Type Table (`4 * literalTypeCount` bytes):** Maps contiguous ranges of `literalId` to constant pool entries at load time:
   * `uint16 typeTag`: `0` = `RAW` (unparsed UTF-8 slice in String Arena, no heap object allocated), `1` = `STRING`, `2` = `BIG_DECIMAL`, `3` = `REGEX` (`Pattern`), `4` = `LOCAL_DATE`, `5` = `LOCAL_DATE_TIME`, `6` = `INSTANT`.
   * `uint16 startLiteralId`: starting index in `arenaOffsets` (range ends at next entry's `startLiteralId`, or `literalCount` for the last entry).
3. **Arena Offsets (`int[literalCount + symbolCount + 1]`):** Byte offsets into String Arena. Length of entry `i` is `offsets[i + 1] - offsets[i]`.
4. **Symbol Hashes (`uint64[symbolCount]`):** 64-bit **FNV-1a** hashes (`offsetBasis = 0xcbf29ce484222325`, `prime = 0x100000001b3`) computed over the raw UTF-8 bytes of symbols `0 .. symbolCount - 1`.

### 1.3 Function Import Table Section (omitted if `FLAG_EXTERNAL_IMPORTS` is set)

* **Function Import Table (`12 * funcImportCount` bytes):**
  * `int nameSymbolId` (`0 .. symbolCount - 1`)
  * `int usedArityMask` (bit `k` is set if invoked with `k` arguments)
  * `uint16 requiredMajor`
  * `uint16 requiredMinMinor`

### 1.4 Bytecode Section (`int[bytecodeIntLen]`)

Each instruction begins with a packed 32-bit `instructionWord` laid out as:

```text
 31                16 15         8 7           0
+--------------------+------------+-------------+

|    aux (16-bit)    | meta (8b)  | opcode (8b) |
+--------------------+------------+-------------+
```

* **`opcode` (`bits 0..7`, `uint8`):**
  * `0x00`: Reserved invalid sentinel (triggers runtime error on uninitialized memory).
  * `0x01..0x7F` (`1..127`): Core VM instructions (`CoreOps`).
  * `0x80..0xFF` (`128..255`): External extension instructions provided at runtime via `OpHandler[]`.
* **`meta` (`bits 8..15`, `uint8`):**
  * Access flags (`FLAG_CACHED = 0x01`, `FLAG_NULL_SAFE = 0x02`, `FLAG_MISSING_SAFE = 0x04`) for GET_FIELD / GET_INDEX.
  * Call flags (`FLAG_CACHED = 0x01`) for CALL_FUNC.
  * Integer / Decimal encoding mode (`0`, `1`, `2`) for `PUSH_INT` / `PUSH_DECIMAL`.
  * Coercion bitmask (`falsyMask`) for `NOT`, `TO_BOOL`, `JUMP_IF_FALSE`, `JUMP_IF_FALSE_PEEK`, `JUMP_IF_TRUE_PEEK`.
  * Loop flags (`FLAG_LOOP_HAS_KEY = 0x01`, `FLAG_LOOP_NULL_SAFE = 0x02`, `FLAG_LOOP_HAS_SIZE = 0x04`) for `LOOP_INIT`.
  * Splice flags (`FLAG_SPLICE_SKIP = 0x01`, `FLAG_SPLICE_NULL_SAFE = 0x02`) for `SPLICE_RAW` (`0x01` only for `SPLICE_LITERAL`). 
  * User-defined format-specific flags or mode bitmask (`extFlags`) for extension opcodes (`0x80..0xFF`).
* **`aux` (`bits 16..31`, `uint16`):**
  * Inline 16-bit immediate operand (`localId`, `literalId`, `symbolId`, `cacheId`, `spanLength`, `targetIp`, `scale`, `val16`, or boolean `0|1`).
  * Argument count (`argCount`, `0..65535`) for `CALL_FUNC`.
  * Trailing 32-bit operand count (`argCount`, `0..65535`) for extension opcodes (`0x80..0xFF`), allowing the core VM to determine instruction length deterministically.
  * **Wide Operand Sentinel (`0xFFFF`):** If `aux == 0xFFFF` (in indices/offsets/addresses), the full 32-bit operand is read from the trailing `ext*` word at the end of the instruction.

### 1.5 Debug Info Section (omitted unless `FLAG_HAS_DEBUG_INFO` is set)

Appended at the end of the file immediately after the Bytecode section:
* `uint32 entryCount` — number of debug source map entries.
* `DebugEntry[entryCount]` (12 bytes per entry):
  * `uint32 ipStart` — start index in `int[] bytecode`.
  * `uint32 sourceOffset` — byte offset in the normalized source template.
  * `uint16 line` — 1-based line (or paragraph) number.
  * `uint16 column` — 1-based column (or character) offset.

---

## 2. Core Instruction Set (`0x01..0x7F`)

| Opcode | Mnemonic | `meta` | `aux` | Trailing `int` Words | Stack Effect (`before -> after`) | Semantics |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0x01` | `NOP` | — | — | — | — | No operation (padding / peephole patching). |
| `0x02` | `GET_FIELD` | `flags` | `symbolId` / `cacheId` *(wide)* | `[extSymbolId]` / `symbolId, [extCacheId]` | `target -> value` | Reads property/key (`0x01` = cached: `aux` holds `cacheId` and trailing `symbolId`; uncached: `aux` holds `symbolId`). `0x02` = null-safe (`?.`), `0x04` = missing-safe. |
| `0x03` | `GET_INDEX` | `flags` | — | — | `target, index -> value` | Reads list/array/map element. `0x02` = null-safe, `0x04` = missing-safe. |
| `0x04` | `PUSH_LOCAL` | — | `localId` *(wide)* | `[extLocalId]` | `-> value` | Pushes local variable (`localId 0` = root `$`). |
| `0x05` | `STORE_LOCAL` | — | `localId` *(wide)* | `[extLocalId]` | `value ->` | Pops value into local variable `localId`. |
| `0x06` | `PUSH_INT` | `mode` | `val16` / `—` | — / `val32` / `hi, lo` | `-> long` | `mode = 0`: sign-extended 16-bit integer from `aux`; `mode = 1`: 32-bit signed integer; `mode = 2`: 64-bit signed integer. |
| `0x07` | `PUSH_DOUBLE` | — | — | `hi, lo` | `-> double` | Pushes IEEE-754 64-bit float. |
| `0x08` | `PUSH_BOOL` | — | `0 \| 1` | — | `-> bool` | Pushes boolean constant from `aux`. |
| `0x09` | `PUSH_NULL` | — | — | — | `-> null` | Pushes `null`. |
| `0x0A` | `PUSH_LITERAL` | — | `literalId` *(wide)* | `[extLiteralId]` | `-> Object` | Pushes materialized constant (`String`, `LocalDate`, etc.) from constant pool. |
| `0x0B` | `PUSH_DECIMAL` | `mode` | `literalId` *(wide)* / `scale` | `[extLiteralId]` / `val32` / `hi, lo` | `-> decimal` | `mode = 0`: cached `BigDecimal` at `literalId`; `mode = 1`: 32-bit scaled integer (`scale = aux`, 1 trailing word); `mode = 2`: 64-bit scaled integer (`scale = aux`, 2 trailing words). |
| `0x0C` | `DUP_X1` | — | — | — | `a, b -> b, a, b` | Duplicates the top operand stack entry and inserts the copy two entries down. |
| `0x0D` | `SWAP` | — | — | — | `a, b -> b, a` | Swaps the top two operand stack entries. |
| `0x0E` | `DUP` | — | — | — | `a -> a, a` | Duplicates the top operand stack entry. |
| `0x0F` | `POP` | — | — | — | `a ->` | Discards the top operand stack entry. |
| `0x10` | `ADD` | — | — | — | `a, b -> res` | Numeric addition (`long`, `scaledDecimal`, `double`, `BigDecimal`) or `String` concatenation if either operand is a `String`. |
| `0x11` | `SUB` | — | — | — | `a, b -> res` | Numeric subtraction (`a - b`). |
| `0x12` | `MUL` | — | — | — | `a, b -> res` | Numeric multiplication (`a * b`). |
| `0x13` | `DIV` | — | — | — | `a, b -> res` | Numeric division (`a / b`). |
| `0x14` | `MOD` | — | — | — | `a, b -> res` | Numeric remainder (`a % b`). |
| `0x15` | `NEG` | — | — | — | `a -> -a` | Unary numeric negation (`-a`). |
| `0x16` | `EQ` | — | — | — | `a, b -> bool` | Structural/numeric equality (`a == b`), null-safe (`null == null` is `true`). |
| `0x17` | `NEQ` | — | — | — | `a, b -> bool` | Structural/numeric inequality (`a != b`). |
| `0x18` | `GT` | — | — | — | `a, b -> bool` | Greater than (`a > b`) for numbers, strings, and `Comparable` types. |
| `0x19` | `LT` | — | — | — | `a, b -> bool` | Less than (`a < b`) for numbers, strings, and `Comparable` types. |
| `0x1A` | `GTE` | — | — | — | `a, b -> bool` | Greater than or equal (`a >= b`). |
| `0x1B` | `LTE` | — | — | — | `a, b -> bool` | Less than or equal (`a <= b`). |
| `0x1C` | `NOT` | `falsyMask` | — | `[literalId]` | `a -> bool` | Logical negation (`!a`) evaluated using `falsyMask`. |
| `0x1D` | `TO_BOOL` | `falsyMask` | — | `[literalId]` | `a -> bool` | Converts top value to boolean using `falsyMask` rules (`0x00` = strict `Boolean` only). |
| `0x20` | `STREAM_SKIP` | — | `spanLength` *(wide)* | `spanStart, [extSpanLength]` | — | Copies source bytes up to `spanStart`, skips `spanLength` bytes. |
| `0x21` | `JUMP` | — | `targetIp` *(wide)* | `targetByte, [extTargetIp]` | — | Skips source stream to `targetByte` and sets `ip = targetIp`. |
| `0x22` | `JUMP_IF_FALSE` | `falsyMask` | `targetIp` *(wide)* | `targetByte, [extTargetIp], [literalId]` | `cond ->` | Pops condition; if falsy per `falsyMask`, skips source stream to `targetByte` and sets `ip = targetIp`. |
| `0x23` | `JUMP_IF_FALSE_PEEK` | `falsyMask` | `targetIp` *(wide)* | `[extTargetIp], [literalId]` | `cond -> cond \|` | Short-circuit `&&`: sets `ip = targetIp` keeping falsy `cond`, or pops `cond` if truthy. |
| `0x24` | `JUMP_IF_TRUE_PEEK` | `falsyMask` | `targetIp` *(wide)* | `[extTargetIp], [literalId]` | `cond -> cond \|` | Short-circuit `\|\|`: sets `ip = targetIp` keeping truthy `cond`, or pops `cond` if falsy. |
| `0x25` | `JUMP_IF_NOT_NULL_PEEK` | — | `targetIp` *(wide)* | `[extTargetIp]` | `val -> val \|` | Short-circuit `?:`: sets `ip = targetIp` keeping non-null `val`, or pops `val` if `null`. |
| `0x26` | `LOOP_INIT` | `flags` | `targetIp` *(wide)* | `spanStart, spanLength, localId, [extTargetIp]` | `iterable ->` | Pins `[spanStart, spanStart + spanLength)` window and binds element to `localId` (`0x01` = key/index in `localId + 1`, `0x02` = null-safe, `0x04` = collection size in `localId + 2`), or skips `spanLength` bytes and jumps to `targetIp` if empty. |
| `0x27` | `LOOP_NEXT` | — | `targetIp` *(wide)* | `[extTargetIp]` | — | Flushes iteration tail to `spanStart + spanLength`; advances iterator to `targetIp` or pops loop frame. |
| `0x28` | `LOOP_BREAK` | — | `targetIp` *(wide)* | `targetByte, [extTargetIp]` | — | Pops active loop frame, unpins window if outermost, skips stream to `targetByte`, sets `ip = targetIp`. |
| `0x30` | `SPLICE_RAW` | `flags` | `spanLength` *(wide)* / `—` | `[spanStart, [extSpanLength]]` | `value ->` | Writes unescaped UTF-8 value. `0x01` (`FLAG_SPLICE_SKIP`) copies source up to `spanStart` and skips `spanLength` bytes first; `0x02` (`FLAG_SPLICE_NULL_SAFE`) writes 0 bytes on `null`. |
| `0x31` | `SPLICE_LITERAL` | `flags` | `literalId` *(wide)* | `[spanStart, spanLength], [extLiteralId]` | — | Writes raw UTF-8 slice of literal `literalId` directly from String Arena. If `0x01` (`FLAG_SPLICE_SKIP`) is set, first copies source up to `spanStart` and skips `spanLength` bytes. |
| `0x32` | `CALL_FUNC` | `flags`| `argCount` | `importId, [cacheId]` | `arg1..argN -> res` | Invokes linked function from Import Table (`0x01` = cached at `cacheId`). |
| `0x80..0xFF` | *Extension Op* | `extFlags` | `argCount` | `arg_0 .. arg_{N-1}` | *user-defined* | Handled via external `OpHandler[]` array passed to `CoreExecutor`. |

---

## 3. Falsy Coercion Bitmask (`falsyMask` in `meta`)

Controls how non-boolean values are coerced to `boolean` (a set bit `1` enables treating the corresponding empty/zero condition as `false`, while all other valid values of that type evaluate to `true`; if a type's bit is `0`, passing that type throws a runtime type error):

| Bit | Hex | Flag Name | Semantics when `1` (enabled) |
| :--- | :--- | :--- | :--- |
| `0` | `0x01` | `NULL` | `null` evaluates to `false`. |
| `1` | `0x02` | `ZERO_NUMBER` | Numeric zero (`0L`, `0.0`, `BigDecimal.ZERO`, `scaledDecimal == 0`) evaluates to `false`; non-zero numbers evaluate to `true`. |
| `2` | `0x04` | `EMPTY_STRING` | Empty string `""` evaluates to `false`; strings with `length() > 0` evaluate to `true`. |
| `3` | `0x08` | `BLANK_STRING` | Whitespace-only or empty strings (`isBlank()`) evaluate to `false`; non-blank strings evaluate to `true`. |
| `4` | `0x10` | `EMPTY_CONTAINER` | Empty `Collection`, `Map`, `Iterable`, or array evaluates to `false`; non-empty evaluates to `true`. |
| `5` | `0x20` | `REGEX_MATCH` | Non-empty strings are tested against the compiled `Pattern` at trailing `[literalId]` (`true` if matched, `false` otherwise). |
| `6..7` | `0xC0` | *Reserved* | Must be `0`. |

## 4. Versioning & Compatibility Rules

* **Engine vs File `majorVersion`:** Must match strictly (`fileMajor == engineMajor`).
* **Engine vs File `minorVersion`:** File minor version must not exceed engine minor version (`fileMinor` <= `engineMinor`).