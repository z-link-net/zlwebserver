//! HPACK Huffman 编码表与解码。
const std = @import("std");

/// HTTP/2 Huffman 解码器 (RFC 7541 Appendix B)
/// 使用预计算的状态机表实现 O(n) 解码，n 为输入字节数
/// RFC 7541 Appendix B Huffman 码表
/// [symbol] = .{ code, nbits }
pub const huffman_codes = [_]struct { code: u32, nbits: u5 }{
    .{ .code = 0x1ff8, .nbits = 13 }, // 0
    .{ .code = 0x7fffd8, .nbits = 23 }, // 1
    .{ .code = 0xfffffe2, .nbits = 28 }, // 2
    .{ .code = 0xfffffe3, .nbits = 28 }, // 3
    .{ .code = 0xfffffe4, .nbits = 28 }, // 4
    .{ .code = 0xfffffe5, .nbits = 28 }, // 5
    .{ .code = 0xfffffe6, .nbits = 28 }, // 6
    .{ .code = 0xfffffe7, .nbits = 28 }, // 7
    .{ .code = 0xfffffe8, .nbits = 28 }, // 8
    .{ .code = 0xffffea, .nbits = 24 }, // 9
    .{ .code = 0x3ffffffc, .nbits = 30 }, // 10
    .{ .code = 0xfffffe9, .nbits = 28 }, // 11
    .{ .code = 0xfffffea, .nbits = 28 }, // 12
    .{ .code = 0x3ffffffd, .nbits = 30 }, // 13
    .{ .code = 0xfffffeb, .nbits = 28 }, // 14
    .{ .code = 0xfffffec, .nbits = 28 }, // 15
    .{ .code = 0xfffffed, .nbits = 28 }, // 16
    .{ .code = 0xfffffee, .nbits = 28 }, // 17
    .{ .code = 0xfffffef, .nbits = 28 }, // 18
    .{ .code = 0xffffff0, .nbits = 28 }, // 19
    .{ .code = 0xffffff1, .nbits = 28 }, // 20
    .{ .code = 0xffffff2, .nbits = 28 }, // 21
    .{ .code = 0x3ffffffe, .nbits = 30 }, // 22
    .{ .code = 0xffffff3, .nbits = 28 }, // 23
    .{ .code = 0xffffff4, .nbits = 28 }, // 24
    .{ .code = 0xffffff5, .nbits = 28 }, // 25
    .{ .code = 0xffffff6, .nbits = 28 }, // 26
    .{ .code = 0xffffff7, .nbits = 28 }, // 27
    .{ .code = 0xffffff8, .nbits = 28 }, // 28
    .{ .code = 0xffffff9, .nbits = 28 }, // 29
    .{ .code = 0xffffffa, .nbits = 28 }, // 30
    .{ .code = 0xffffffb, .nbits = 28 }, // 31
    .{ .code = 0x14, .nbits = 6 }, // 32 ' '
    .{ .code = 0x3f8, .nbits = 10 }, // 33 '!'
    .{ .code = 0x3f9, .nbits = 10 }, // 34 '"'
    .{ .code = 0xffa, .nbits = 12 }, // 35 '#'
    .{ .code = 0x1ff9, .nbits = 13 }, // 36 '$'
    .{ .code = 0x15, .nbits = 6 }, // 37 '%'
    .{ .code = 0xf8, .nbits = 8 }, // 38 '&'
    .{ .code = 0x7fa, .nbits = 11 }, // 39 '\''
    .{ .code = 0x3fa, .nbits = 10 }, // 40 '('
    .{ .code = 0x3fb, .nbits = 10 }, // 41 ')'
    .{ .code = 0xf9, .nbits = 8 }, // 42 '*'
    .{ .code = 0x7fb, .nbits = 11 }, // 43 '+'
    .{ .code = 0xfa, .nbits = 8 }, // 44 ','
    .{ .code = 0x16, .nbits = 6 }, // 45 '-'
    .{ .code = 0x17, .nbits = 6 }, // 46 '.'
    .{ .code = 0x18, .nbits = 6 }, // 47 '/'
    .{ .code = 0x0, .nbits = 5 }, // 48 '0'
    .{ .code = 0x1, .nbits = 5 }, // 49 '1'
    .{ .code = 0x2, .nbits = 5 }, // 50 '2'
    .{ .code = 0x19, .nbits = 6 }, // 51 '3'
    .{ .code = 0x1a, .nbits = 6 }, // 52 '4'
    .{ .code = 0x1b, .nbits = 6 }, // 53 '5'
    .{ .code = 0x1c, .nbits = 6 }, // 54 '6'
    .{ .code = 0x1d, .nbits = 6 }, // 55 '7'
    .{ .code = 0x1e, .nbits = 6 }, // 56 '8'
    .{ .code = 0x1f, .nbits = 6 }, // 57 '9'
    .{ .code = 0x5c, .nbits = 7 }, // 58 ':'
    .{ .code = 0xfb, .nbits = 8 }, // 59 ';'
    .{ .code = 0x7ffc, .nbits = 15 }, // 60 '<'
    .{ .code = 0x20, .nbits = 6 }, // 61 '='
    .{ .code = 0xffb, .nbits = 12 }, // 62 '>'
    .{ .code = 0x3fc, .nbits = 10 }, // 63 '?'
    .{ .code = 0x1ffa, .nbits = 13 }, // 64 '@'
    .{ .code = 0x21, .nbits = 6 }, // 65 'A'
    .{ .code = 0x5d, .nbits = 7 }, // 66 'B'
    .{ .code = 0x5e, .nbits = 7 }, // 67 'C'
    .{ .code = 0x5f, .nbits = 7 }, // 68 'D'
    .{ .code = 0x60, .nbits = 7 }, // 69 'E'
    .{ .code = 0x61, .nbits = 7 }, // 70 'F'
    .{ .code = 0x62, .nbits = 7 }, // 71 'G'
    .{ .code = 0x63, .nbits = 7 }, // 72 'H'
    .{ .code = 0x64, .nbits = 7 }, // 73 'I'
    .{ .code = 0x65, .nbits = 7 }, // 74 'J'
    .{ .code = 0x66, .nbits = 7 }, // 75 'K'
    .{ .code = 0x67, .nbits = 7 }, // 76 'L'
    .{ .code = 0x68, .nbits = 7 }, // 77 'M'
    .{ .code = 0x69, .nbits = 7 }, // 78 'N'
    .{ .code = 0x6a, .nbits = 7 }, // 79 'O'
    .{ .code = 0x6b, .nbits = 7 }, // 80 'P'
    .{ .code = 0x6c, .nbits = 7 }, // 81 'Q'
    .{ .code = 0x6d, .nbits = 7 }, // 82 'R'
    .{ .code = 0x6e, .nbits = 7 }, // 83 'S'
    .{ .code = 0x6f, .nbits = 7 }, // 84 'T'
    .{ .code = 0x70, .nbits = 7 }, // 85 'U'
    .{ .code = 0x71, .nbits = 7 }, // 86 'V'
    .{ .code = 0x72, .nbits = 7 }, // 87 'W'
    .{ .code = 0xfc, .nbits = 8 }, // 88 'X'
    .{ .code = 0x73, .nbits = 7 }, // 89 'Y'
    .{ .code = 0xfd, .nbits = 8 }, // 90 'Z'
    .{ .code = 0x1ffb, .nbits = 13 }, // 91 '['
    .{ .code = 0x7fff0, .nbits = 19 }, // 92 '\'
    .{ .code = 0x1ffc, .nbits = 13 }, // 93 ']'
    .{ .code = 0x3ffc, .nbits = 14 }, // 94 '^'
    .{ .code = 0x22, .nbits = 6 }, // 95 '_'
    .{ .code = 0x7ffd, .nbits = 15 }, // 96 '`'（P1-fix：原表 nbits=19 抄录错误，RFC 7541 App.B 为 15 位；旧解码器据此永远无法正确解出反引号字符）
    .{ .code = 0x3, .nbits = 5 }, // 97 'a'
    .{ .code = 0x23, .nbits = 6 }, // 98 'b'
    .{ .code = 0x4, .nbits = 5 }, // 99 'c'
    .{ .code = 0x24, .nbits = 6 }, // 100 'd'
    .{ .code = 0x5, .nbits = 5 }, // 101 'e'
    .{ .code = 0x25, .nbits = 6 }, // 102 'f'
    .{ .code = 0x26, .nbits = 6 }, // 103 'g'
    .{ .code = 0x27, .nbits = 6 }, // 104 'h'
    .{ .code = 0x6, .nbits = 5 }, // 105 'i'
    .{ .code = 0x74, .nbits = 7 }, // 106 'j'
    .{ .code = 0x75, .nbits = 7 }, // 107 'k'
    .{ .code = 0x28, .nbits = 6 }, // 108 'l'
    .{ .code = 0x29, .nbits = 6 }, // 109 'm'
    .{ .code = 0x2a, .nbits = 6 }, // 110 'n'
    .{ .code = 0x7, .nbits = 5 }, // 111 'o'
    .{ .code = 0x2b, .nbits = 6 }, // 112 'p'
    .{ .code = 0x76, .nbits = 7 }, // 113 'q'
    .{ .code = 0x2c, .nbits = 6 }, // 114 'r'
    .{ .code = 0x8, .nbits = 5 }, // 115 's'
    .{ .code = 0x9, .nbits = 5 }, // 116 't'
    .{ .code = 0x2d, .nbits = 6 }, // 117 'u'
    .{ .code = 0x77, .nbits = 7 }, // 118 'v'
    .{ .code = 0x78, .nbits = 7 }, // 119 'w'
    .{ .code = 0x79, .nbits = 7 }, // 120 'x'
    .{ .code = 0x7a, .nbits = 7 }, // 121 'y'
    .{ .code = 0x7b, .nbits = 7 }, // 122 'z'
    .{ .code = 0x7ffe, .nbits = 15 }, // 123 '{'
    .{ .code = 0x7fc, .nbits = 11 }, // 124 '|'
    .{ .code = 0x3ffd, .nbits = 14 }, // 125 '}'
    .{ .code = 0x1ffd, .nbits = 13 }, // 126 '~'
    .{ .code = 0xffffffc, .nbits = 28 }, // 127
    .{ .code = 0xfffe6, .nbits = 20 }, // 128
    .{ .code = 0x3fffd2, .nbits = 22 }, // 129
    .{ .code = 0xfffe7, .nbits = 20 }, // 130
    .{ .code = 0xfffe8, .nbits = 20 }, // 131
    .{ .code = 0x3fffd3, .nbits = 22 }, // 132
    .{ .code = 0x3fffd4, .nbits = 22 }, // 133
    .{ .code = 0x3fffd5, .nbits = 22 }, // 134
    .{ .code = 0x7fffd9, .nbits = 23 }, // 135
    .{ .code = 0x3fffd6, .nbits = 22 }, // 136
    .{ .code = 0x7fffda, .nbits = 23 }, // 137
    .{ .code = 0x7fffdb, .nbits = 23 }, // 138
    .{ .code = 0x7fffdc, .nbits = 23 }, // 139
    .{ .code = 0x7fffdd, .nbits = 23 }, // 140
    .{ .code = 0x7fffde, .nbits = 23 }, // 141
    .{ .code = 0xffffeb, .nbits = 24 }, // 142
    .{ .code = 0x7fffdf, .nbits = 23 }, // 143
    .{ .code = 0xffffec, .nbits = 24 }, // 144
    .{ .code = 0xffffed, .nbits = 24 }, // 145
    .{ .code = 0x3fffd7, .nbits = 22 }, // 146
    .{ .code = 0x7fffe0, .nbits = 23 }, // 147
    .{ .code = 0xffffee, .nbits = 24 }, // 148
    .{ .code = 0x7fffe1, .nbits = 23 }, // 149
    .{ .code = 0x7fffe2, .nbits = 23 }, // 150
    .{ .code = 0x7fffe3, .nbits = 23 }, // 151
    .{ .code = 0x7fffe4, .nbits = 23 }, // 152
    .{ .code = 0x1fffdc, .nbits = 21 }, // 153
    .{ .code = 0x3fffd8, .nbits = 22 }, // 154
    .{ .code = 0x7fffe5, .nbits = 23 }, // 155
    .{ .code = 0x3fffd9, .nbits = 22 }, // 156
    .{ .code = 0x7fffe6, .nbits = 23 }, // 157
    .{ .code = 0x7fffe7, .nbits = 23 }, // 158
    .{ .code = 0xffffef, .nbits = 24 }, // 159
    .{ .code = 0x3fffda, .nbits = 22 }, // 160
    .{ .code = 0x1fffdd, .nbits = 21 }, // 161
    .{ .code = 0xfffe9, .nbits = 20 }, // 162
    .{ .code = 0x3fffdb, .nbits = 22 }, // 163
    .{ .code = 0x3fffdc, .nbits = 22 }, // 164
    .{ .code = 0x7fffe8, .nbits = 23 }, // 165
    .{ .code = 0x7fffe9, .nbits = 23 }, // 166
    .{ .code = 0x1fffde, .nbits = 21 }, // 167
    .{ .code = 0x7fffea, .nbits = 23 }, // 168
    .{ .code = 0x3fffdd, .nbits = 22 }, // 169
    .{ .code = 0x3fffde, .nbits = 22 }, // 170
    .{ .code = 0xfffff0, .nbits = 24 }, // 171
    .{ .code = 0x1fffdf, .nbits = 21 }, // 172
    .{ .code = 0x3fffdf, .nbits = 22 }, // 173
    .{ .code = 0x7fffeb, .nbits = 23 }, // 174
    .{ .code = 0x7fffec, .nbits = 23 }, // 175
    .{ .code = 0x1fffe0, .nbits = 21 }, // 176
    .{ .code = 0x1fffe1, .nbits = 21 }, // 177
    .{ .code = 0x3fffe0, .nbits = 22 }, // 178
    .{ .code = 0x1fffe2, .nbits = 21 }, // 179
    .{ .code = 0x7fffed, .nbits = 23 }, // 180
    .{ .code = 0x3fffe1, .nbits = 22 }, // 181
    .{ .code = 0x7fffee, .nbits = 23 }, // 182
    .{ .code = 0x7fffef, .nbits = 23 }, // 183
    .{ .code = 0xfffea, .nbits = 20 }, // 184
    .{ .code = 0x3fffe2, .nbits = 22 }, // 185
    .{ .code = 0x3fffe3, .nbits = 22 }, // 186
    .{ .code = 0x3fffe4, .nbits = 22 }, // 187
    .{ .code = 0x7ffff0, .nbits = 23 }, // 188
    .{ .code = 0x3fffe5, .nbits = 22 }, // 189
    .{ .code = 0x3fffe6, .nbits = 22 }, // 190
    .{ .code = 0x7ffff1, .nbits = 23 }, // 191
    .{ .code = 0x3ffffe0, .nbits = 26 }, // 192
    .{ .code = 0x3ffffe1, .nbits = 26 }, // 193
    .{ .code = 0xfffeb, .nbits = 20 }, // 194
    .{ .code = 0x7fff1, .nbits = 19 }, // 195
    .{ .code = 0x3fffe7, .nbits = 22 }, // 196
    .{ .code = 0x7ffff2, .nbits = 23 }, // 197
    .{ .code = 0x3fffe8, .nbits = 22 }, // 198
    .{ .code = 0x1ffffec, .nbits = 25 }, // 199
    .{ .code = 0x3ffffe2, .nbits = 26 }, // 200
    .{ .code = 0x3ffffe3, .nbits = 26 }, // 201
    .{ .code = 0x3ffffe4, .nbits = 26 }, // 202
    .{ .code = 0x7ffffde, .nbits = 27 }, // 203
    .{ .code = 0x7ffffdf, .nbits = 27 }, // 204
    .{ .code = 0x3ffffe5, .nbits = 26 }, // 205
    .{ .code = 0xfffff1, .nbits = 24 }, // 206
    .{ .code = 0x1ffffed, .nbits = 25 }, // 207
    .{ .code = 0x7fff2, .nbits = 19 }, // 208
    .{ .code = 0x1fffe3, .nbits = 21 }, // 209
    .{ .code = 0x3ffffe6, .nbits = 26 }, // 210
    .{ .code = 0x7ffffe0, .nbits = 27 }, // 211
    .{ .code = 0x7ffffe1, .nbits = 27 }, // 212
    .{ .code = 0x3ffffe7, .nbits = 26 }, // 213
    .{ .code = 0x7ffffe2, .nbits = 27 }, // 214
    .{ .code = 0xfffff2, .nbits = 24 }, // 215
    .{ .code = 0x1fffe4, .nbits = 21 }, // 216
    .{ .code = 0x1fffe5, .nbits = 21 }, // 217
    .{ .code = 0x3ffffe8, .nbits = 26 }, // 218
    .{ .code = 0x3ffffe9, .nbits = 26 }, // 219
    .{ .code = 0xffffffd, .nbits = 28 }, // 220
    .{ .code = 0x7ffffe3, .nbits = 27 }, // 221
    .{ .code = 0x7ffffe4, .nbits = 27 }, // 222
    .{ .code = 0x7ffffe5, .nbits = 27 }, // 223
    .{ .code = 0xfffec, .nbits = 20 }, // 224
    .{ .code = 0xfffff3, .nbits = 24 }, // 225
    .{ .code = 0xfffed, .nbits = 20 }, // 226
    .{ .code = 0x1fffe6, .nbits = 21 }, // 227
    .{ .code = 0x3fffe9, .nbits = 22 }, // 228
    .{ .code = 0x1fffe7, .nbits = 21 }, // 229
    .{ .code = 0x1fffe8, .nbits = 21 }, // 230
    .{ .code = 0x7ffff3, .nbits = 23 }, // 231
    .{ .code = 0x3fffea, .nbits = 22 }, // 232
    .{ .code = 0x3fffeb, .nbits = 22 }, // 233
    .{ .code = 0x1ffffee, .nbits = 25 }, // 234
    .{ .code = 0x1ffffef, .nbits = 25 }, // 235
    .{ .code = 0xfffff4, .nbits = 24 }, // 236
    .{ .code = 0xfffff5, .nbits = 24 }, // 237
    .{ .code = 0x3ffffea, .nbits = 26 }, // 238
    .{ .code = 0x7ffff4, .nbits = 23 }, // 239
    .{ .code = 0x3ffffeb, .nbits = 26 }, // 240
    .{ .code = 0x7ffffe6, .nbits = 27 }, // 241
    .{ .code = 0x3ffffec, .nbits = 26 }, // 242
    .{ .code = 0x3ffffed, .nbits = 26 }, // 243
    .{ .code = 0x7ffffe7, .nbits = 27 }, // 244
    .{ .code = 0x7ffffe8, .nbits = 27 }, // 245
    .{ .code = 0x7ffffe9, .nbits = 27 }, // 246
    .{ .code = 0x7ffffea, .nbits = 27 }, // 247
    .{ .code = 0x7ffffeb, .nbits = 27 }, // 248
    .{ .code = 0xffffffe, .nbits = 28 }, // 249
    .{ .code = 0x7ffffec, .nbits = 27 }, // 250
    .{ .code = 0x7ffffed, .nbits = 27 }, // 251
    .{ .code = 0x7ffffee, .nbits = 27 }, // 252
    .{ .code = 0x7ffffef, .nbits = 27 }, // 253
    .{ .code = 0x7fffff0, .nbits = 27 }, // 254
    .{ .code = 0x3ffffee, .nbits = 26 }, // 255
    .{ .code = 0x3fffffff, .nbits = 30 }, // 256 EOS
};

/// canonical Huffman 解码表：每码长一条 [first_code, first_code+count) 连续区间，
/// 区间起点即规范首码（comptime 校验不满足 canonical 形式时直接编译失败）。
const CanonTable = struct {
    count: [31]u16,
    first_code: [31]u32,
    first_sym: [31]u16,
    sorted_syms: [257]u16,
};

const CANON: CanonTable = blk: {
    @setEvalBranchQuota(200000);
    var counts = [_]u16{0} ** 31;
    var codes_arr = [_][257]u32{[_]u32{0} ** 257} ** 31;
    var syms_arr = [_][257]u16{[_]u16{0} ** 257} ** 31;
    for (huffman_codes, 0..) |e, sym| {
        const L: usize = e.nbits;
        if (L < 1 or L > 30) @compileError("huffman code length out of range");
        const pos = counts[L];
        counts[L] += 1;
        var j: usize = pos;
        while (j > 0 and codes_arr[L][j - 1] > e.code) : (j -= 1) {
            codes_arr[L][j] = codes_arr[L][j - 1];
            syms_arr[L][j] = syms_arr[L][j - 1];
        }
        codes_arr[L][j] = e.code;
        syms_arr[L][j] = @intCast(sym);
    }
    var t: CanonTable = .{
        .count = counts,
        .first_code = [_]u32{0} ** 31,
        .first_sym = [_]u16{0} ** 31,
        .sorted_syms = [_]u16{0} ** 257,
    };
    var first_code: u32 = 0;
    var total: u32 = 0;
    var idx: u16 = 0;
    var L: usize = 1;
    while (L <= 30) : (L += 1) {
        t.first_code[L] = first_code;
        t.first_sym[L] = idx;
        const cnt = counts[L];
        // 区间连续性校验（规范码：同码长的码字从 first_code 起连续编号）
        var j: usize = 0;
        while (j < cnt) : (j += 1) {
            if (codes_arr[L][j] != first_code + j) @compileError("huffman table is not canonical");
            t.sorted_syms[idx + @as(u16, @intCast(j))] = syms_arr[L][j];
        }
        idx += cnt;
        total += cnt;
        first_code = (first_code + cnt) << 1;
    }
    if (total != 257) @compileError("huffman table symbol count mismatch");
    break :blk t;
};

const FastEntry = struct {
    sym: u16,
    nbits: u6,
};

/// 8-bit 预计算快速查找表：对于 <= 8 位的常见高频符号（ASCII 字母、数字、基础符号等），
/// 单次查表 O(1) 立即解析符号并消耗对应比特，大幅消除逐比特分支预测失真。
const FAST_8BIT_TABLE: [256]FastEntry = blk: {
    @setEvalBranchQuota(100000);
    var table = [_]FastEntry{.{ .sym = 0xFFFF, .nbits = 0 }} ** 256;
    for (huffman_codes, 0..) |e, sym| {
        if (e.nbits <= 8 and sym != 256) {
            const shift: u3 = @intCast(8 - e.nbits);
            const base: usize = @as(usize, e.code) << shift;
            const count: usize = @as(usize, 1) << shift;
            var i: usize = 0;
            while (i < count) : (i += 1) {
                table[base + i] = .{
                    .sym = @intCast(sym),
                    .nbits = @intCast(e.nbits),
                };
            }
        }
    }
    break :blk table;
};

/// 核心解码：8-bit 表驱动快路径 + canonical 区间匹配兜底（RFC 7541 Appendix B）。
/// dest 为 null 时只计数不写出（供 decodedLen 复用，消除双份逻辑）。
fn decodeCore(src_bytes: []const u8, dest: ?[]u8) !usize {
    var bit_buffer: u64 = 0;
    var bits_in_buffer: u6 = 0;
    var di: usize = 0;
    var si: usize = 0;
    outer: while (true) {
        // 填充比特缓冲区到至少 30 bits（最长编码为 30 bits）
        while (bits_in_buffer < 30 and si < src_bytes.len) {
            bit_buffer = (bit_buffer << 8) | src_bytes[si];
            si += 1;
            bits_in_buffer += 8;
        }
        if (bits_in_buffer == 0) break; // 输入耗尽且恰在符号边界：正常结束

        // 8-bit 表驱动极速路径（覆盖绝大多数常见 HTTP 头部字符）
        if (bits_in_buffer >= 8) {
            const peek: u8 = @truncate(bit_buffer >> (bits_in_buffer - 8));
            const fast = FAST_8BIT_TABLE[peek];
            if (fast.nbits > 0) {
                if (dest) |d| {
                    if (di >= d.len) return error.HuffmanBufferTooSmall;
                    d[di] = @intCast(fast.sym);
                }
                di += 1;
                bits_in_buffer -= fast.nbits;
                bit_buffer &= (@as(u64, 1) << @intCast(bits_in_buffer)) - 1;
                continue :outer;
            }
        }

        var code: u32 = 0;
        var l: usize = 0;
        while (l < 30) {
            if (bits_in_buffer == 0) {
                // 输入耗尽仍未命中任何码字：尾部补码必须是 ≤7 位全 1（RFC 7541 §5.2）
                if (l > 7) return error.HuffmanInvalidEncoding;
                if (l == 0 or code != (@as(u32, 1) << @intCast(l)) - 1) return error.HuffmanInvalidEncoding;
                break :outer;
            }
            bits_in_buffer -= 1;
            code = (code << 1) | @as(u32, @intCast((bit_buffer >> bits_in_buffer) & 1));
            l += 1;
            const li: usize = l;
            const cnt = CANON.count[li];
            if (cnt > 0 and code >= CANON.first_code[li] and code - CANON.first_code[li] < cnt) {
                const sym = CANON.sorted_syms[CANON.first_sym[li] + code - CANON.first_code[li]];
                if (sym == 256) {
                    // EOS — 不应出现在有效编码中
                    return error.HuffmanEOS;
                }
                if (dest) |d| {
                    if (di >= d.len) return error.HuffmanBufferTooSmall;
                    d[di] = @intCast(sym);
                }
                di += 1;
                // 消耗已匹配的比特
                bit_buffer &= (@as(u64, 1) << @intCast(bits_in_buffer)) - 1;
                continue :outer;
            }
        }
        return error.HuffmanInvalidEncoding; // 30 位仍无匹配 → 非法编码
    }
    return di;
}

/// Huffman 解码器：将 Huffman 编码的字节流解码为原始字符串（canonical 区间匹配）
pub fn decode(src: []const u8, dest: []u8) !usize {
    return decodeCore(src, dest);
}

/// 计算 Huffman 编码字符串的解码后长度（用于预分配缓冲区）
pub fn decodedLen(src: []const u8) !usize {
    return decodeCore(src, null);
}

test "huffman: Huffman decode www.example.com" {
    // RFC 7541 Appendix C.4.1: "www.example.com" 的 Huffman 编码
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var dest: [64]u8 = undefined;
    const decoded_len = try decode(&encoded, &dest);
    try std.testing.expectEqualStrings("www.example.com", dest[0..decoded_len]);
}

test "huffman: Huffman decodedLen" {
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    const len = try decodedLen(&encoded);
    try std.testing.expectEqual(@as(usize, 15), len);
}

test "huffman: Huffman decode digit string with all-1 padding" {
    // "312019999" 按 RFC 7541 App.B 规范码编码（round-trip 由表驱动编码器生成）
    const encoded = [_]u8{ 0x64, 0x22, 0x00, 0x5f, 0x7d, 0xf7, 0xff };
    var dest: [32]u8 = undefined;
    const len = try decode(&encoded, &dest);
    try std.testing.expectEqualStrings("312019999", dest[0..len]);
    try std.testing.expectEqual(@as(usize, 9), try decodedLen(&encoded));
}

test "huffman: Huffman EOS sequence rejected" {
    // 30 位全 1 = EOS 码（0x3fffffff）：不得出现在有效编码中
    const eos = [_]u8{ 0xff, 0xff, 0xff, 0xff };
    var dest: [8]u8 = undefined;
    try std.testing.expectError(error.HuffmanEOS, decode(&eos, &dest));
}

test "huffman: Huffman non-all-1 trailing padding rejected" {
    // 合法向量末字节补码改为非全 1 → HuffmanInvalidEncoding
    const bad = [_]u8{ 0x64, 0x22, 0x00, 0x5f, 0x7d, 0xf7, 0x00 };
    var dest: [16]u8 = undefined;
    try std.testing.expectError(error.HuffmanInvalidEncoding, decode(&bad, &dest));
}

test "huffman: Huffman buffer too small rejected" {
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var dest: [4]u8 = undefined;
    try std.testing.expectError(error.HuffmanBufferTooSmall, decode(&encoded, &dest));
    // decodedLen 不写 dest，不受容量影响
    try std.testing.expectEqual(@as(usize, 15), try decodedLen(&encoded));
}
