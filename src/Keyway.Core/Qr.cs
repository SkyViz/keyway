// SPDX-License-Identifier: Apache-2.0
// Vote 10: a small QR Code encoder (ISO/IEC 18004) so two-factor setup can show a code to scan, with no third-party library.
// Byte mode and error-correction level M only, versions 1-40, the mask chosen by the standard penalty rules. It only draws;
// it never decodes. The tests check it against values from the standard (capacities, format and version words, alignment
// positions) and against an independent check of every Reed-Solomon block.
using System;
using System.Collections.Generic;
using System.Text;

namespace Keyway.Core
{
    public sealed class QrCode
    {
        public readonly int Version, Size, Mask;
        readonly bool[,] dark;       // [y, x]
        readonly bool[,] function;   // [y, x]: finder, timing, alignment, format and version modules

        public bool this[int x, int y] { get { return dark[y, x]; } }

        // Level M, indexed by version (1-40); index 0 is unused.
        static readonly int[] EccPerBlock = { -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26,
                                               28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28 };
        static readonly int[] Blocks = { -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25,
                                          26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49 };
        const int FormatBitsM = 0;   // the two error-correction bits for level M

        public static QrCode EncodeText(string text) { return Encode(Encoding.UTF8.GetBytes(text)); }

        public static QrCode Encode(byte[] data)
        {
            if (data == null) throw new ArgumentNullException("data");
            int ver = 1;
            for (; ; ver++)
            {
                if (ver > 40) throw new ArgumentException("Too long for a QR code at level M (" + data.Length + " bytes).");
                if (4 + CountBits(ver) + 8L * data.Length <= DataCodewords(ver) * 8) break;
            }
            // Mode 0100 (byte), the count, the data, a terminator of up to 4 zero bits, zero bits to a byte, then pad bytes.
            List<bool> bits = new List<bool>();
            Append(bits, 4, 4);
            Append(bits, data.Length, CountBits(ver));
            foreach (byte b in data) Append(bits, b, 8);
            int cap = DataCodewords(ver) * 8;
            Append(bits, 0, Math.Min(4, cap - bits.Count));
            Append(bits, 0, (8 - bits.Count % 8) % 8);
            for (int pad = 0xEC; bits.Count < cap; pad ^= 0xEC ^ 0x11) Append(bits, pad, 8);
            byte[] codewords = new byte[bits.Count / 8];
            for (int i = 0; i < bits.Count; i++) if (bits[i]) codewords[i >> 3] |= (byte)(0x80 >> (i & 7));
            return new QrCode(ver, Interleave(ver, codewords));
        }

        QrCode(int ver, byte[] allCodewords)
        {
            Version = ver;
            Size = ver * 4 + 17;
            dark = new bool[Size, Size];
            function = new bool[Size, Size];
            DrawFunctionPatterns();
            DrawCodewords(allCodewords);
            int best = -1; long bestPenalty = long.MaxValue;
            for (int m = 0; m < 8; m++)
            {
                ApplyMask(m); DrawFormat(m);
                long p = Penalty();
                if (p < bestPenalty) { best = m; bestPenalty = p; }
                ApplyMask(m);   // XOR again to undo
            }
            Mask = best;
            ApplyMask(best); DrawFormat(best);
        }

        /// Rows from top to bottom, '1' for dark, without the quiet zone (draw 4 light modules around it).
        public string[] Rows()
        {
            string[] r = new string[Size];
            for (int y = 0; y < Size; y++)
            {
                char[] c = new char[Size];
                for (int x = 0; x < Size; x++) c[x] = dark[y, x] ? '1' : '0';
                r[y] = new string(c);
            }
            return r;
        }

        /// For a terminal: two module rows per line in half-block characters, with the 4-module quiet zone. By default the
        /// blocks are the light modules, which suits a terminal with a dark background; pass lightBackground for the reverse.
        public string ToTerminal(bool lightBackground)
        {
            StringBuilder sb = new StringBuilder();
            for (int y = -4; y < Size + 4; y += 2)
            {
                for (int x = -4; x < Size + 4; x++)
                {
                    bool top = Dark(x, y) == lightBackground, bottom = Dark(x, y + 1) == lightBackground;
                    sb.Append(top && bottom ? '█' : top ? '▀' : bottom ? '▄' : ' ');
                }
                sb.Append('\n');
            }
            return sb.ToString();
        }

        bool Dark(int x, int y) { return x >= 0 && y >= 0 && x < Size && y < Size && dark[y, x]; }

        // ---- sizes ----

        public static int CountBits(int ver) { return ver <= 9 ? 8 : 16; }

        /// Modules left for data and error correction once the function patterns are drawn.
        public static int RawDataModules(int ver)
        {
            int result = (16 * ver + 128) * ver + 64;
            if (ver >= 2)
            {
                int n = ver / 7 + 2;
                result -= (25 * n - 10) * n - 55;
                if (ver >= 7) result -= 36;
            }
            return result;
        }

        public static int TotalCodewords(int ver) { return RawDataModules(ver) / 8; }
        public static int DataCodewords(int ver) { return TotalCodewords(ver) - EccPerBlock[ver] * Blocks[ver]; }
        public static int EccCodewordsPerBlock(int ver) { return EccPerBlock[ver]; }
        public static int BlockCount(int ver) { return Blocks[ver]; }

        /// Largest byte-mode payload at level M for this version.
        public static int ByteCapacity(int ver) { return (DataCodewords(ver) * 8 - 4 - CountBits(ver)) / 8; }

        public static int[] AlignmentPositions(int ver)
        {
            if (ver == 1) return new int[0];
            int n = ver / 7 + 2;
            int step = ver == 32 ? 26 : (ver * 4 + n * 2 + 1) / (n * 2 - 2) * 2;
            int[] r = new int[n];
            r[0] = 6;
            for (int i = n - 1, pos = ver * 4 + 10; i >= 1; i--, pos -= step) r[i] = pos;
            return r;
        }

        /// The 15-bit format word for level M and this mask, BCH-protected and XORed with 101010000010010.
        public static int FormatWord(int mask)
        {
            int data = FormatBitsM << 3 | mask, rem = data;
            for (int i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
            return (data << 10 | rem) ^ 0x5412;
        }

        /// The 18-bit version word (versions 7 and up).
        public static int VersionWord(int ver)
        {
            int rem = ver;
            for (int i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            return ver << 12 | rem;
        }

        // ---- error correction ----

        /// Splits the data codewords into blocks, adds each block's Reed-Solomon codewords and interleaves them.
        static byte[] Interleave(int ver, byte[] data)
        {
            int nBlocks = Blocks[ver], eccLen = EccPerBlock[ver], raw = TotalCodewords(ver);
            int nShort = nBlocks - raw % nBlocks, shortLen = raw / nBlocks;
            byte[] divisor = RsDivisor(eccLen);
            byte[][] blocks = new byte[nBlocks][];
            for (int i = 0, k = 0; i < nBlocks; i++)
            {
                int datLen = shortLen - eccLen + (i < nShort ? 0 : 1);
                byte[] dat = new byte[datLen];
                Array.Copy(data, k, dat, 0, datLen);
                k += datLen;
                byte[] ecc = RsRemainder(dat, divisor);
                byte[] block = new byte[shortLen + 1];
                Array.Copy(dat, 0, block, 0, datLen);
                Array.Copy(ecc, 0, block, block.Length - eccLen, eccLen);   // short blocks leave a gap before their ECC
                blocks[i] = block;
            }
            byte[] result = new byte[raw];
            int o = 0;
            for (int i = 0; i < shortLen + 1; i++)
                for (int j = 0; j < nBlocks; j++)
                    if (i != shortLen - eccLen || j >= nShort) result[o++] = blocks[j][i];
            return result;
        }

        static byte[] RsDivisor(int degree)
        {
            byte[] r = new byte[degree];
            r[degree - 1] = 1;
            int root = 1;
            for (int i = 0; i < degree; i++)
            {
                for (int j = 0; j < degree; j++)
                {
                    r[j] = GfMul(r[j], root);
                    if (j + 1 < degree) r[j] ^= r[j + 1];
                }
                root = GfMul(root, 2);
            }
            return r;
        }

        static byte[] RsRemainder(byte[] data, byte[] divisor)
        {
            byte[] r = new byte[divisor.Length];
            foreach (byte b in data)
            {
                int factor = b ^ r[0];
                Array.Copy(r, 1, r, 0, r.Length - 1);
                r[r.Length - 1] = 0;
                for (int i = 0; i < r.Length; i++) r[i] ^= GfMul(divisor[i], factor);
            }
            return r;
        }

        /// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1.
        public static byte GfMul(int x, int y)
        {
            int z = 0;
            for (int i = 7; i >= 0; i--)
            {
                z = (z << 1) ^ ((z >> 7) * 0x11D);
                z ^= ((y >> i) & 1) * x;
            }
            return (byte)z;
        }

        // ---- drawing ----

        void Set(int x, int y, bool isDark) { dark[y, x] = isDark; function[y, x] = true; }

        void DrawFunctionPatterns()
        {
            for (int i = 0; i < Size; i++) { Set(6, i, i % 2 == 0); Set(i, 6, i % 2 == 0); }
            Finder(3, 3); Finder(Size - 4, 3); Finder(3, Size - 4);
            int[] al = AlignmentPositions(Version);
            int n = al.Length;
            for (int i = 0; i < n; i++)
                for (int j = 0; j < n; j++)
                    if (!(i == 0 && j == 0 || i == 0 && j == n - 1 || i == n - 1 && j == 0))
                        for (int dy = -2; dy <= 2; dy++)
                            for (int dx = -2; dx <= 2; dx++)
                                Set(al[i] + dx, al[j] + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
            DrawFormat(0);   // reserves the format modules; redrawn for each mask
            if (Version >= 7)
            {
                int v = VersionWord(Version);
                for (int i = 0; i < 18; i++)
                {
                    bool bit = ((v >> i) & 1) != 0;
                    int a = Size - 11 + i % 3, b = i / 3;
                    Set(a, b, bit); Set(b, a, bit);
                }
            }
        }

        void Finder(int cx, int cy)
        {
            for (int dy = -4; dy <= 4; dy++)
                for (int dx = -4; dx <= 4; dx++)
                {
                    int x = cx + dx, y = cy + dy;
                    int d = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    if (x >= 0 && x < Size && y >= 0 && y < Size) Set(x, y, d != 2 && d != 4);
                }
        }

        void DrawFormat(int mask)
        {
            int f = FormatWord(mask);
            Func<int, bool> bit = i => ((f >> i) & 1) != 0;
            for (int i = 0; i <= 5; i++) Set(8, i, bit(i));
            Set(8, 7, bit(6)); Set(8, 8, bit(7)); Set(7, 8, bit(8));
            for (int i = 9; i < 15; i++) Set(14 - i, 8, bit(i));
            for (int i = 0; i < 8; i++) Set(Size - 1 - i, 8, bit(i));
            for (int i = 8; i < 15; i++) Set(8, Size - 15 + i, bit(i));
            Set(8, Size - 8, true);   // always dark
        }

        void DrawCodewords(byte[] data)
        {
            int i = 0;
            for (int right = Size - 1; right >= 1; right -= 2)
            {
                if (right == 6) right = 5;   // skip the vertical timing column
                for (int vert = 0; vert < Size; vert++)
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        bool upward = ((right + 1) & 2) == 0;
                        int y = upward ? Size - 1 - vert : vert;
                        if (!function[y, x] && i < data.Length * 8)
                        {
                            dark[y, x] = ((data[i >> 3] >> (7 - (i & 7))) & 1) != 0;
                            i++;
                        }
                    }
            }
        }

        public static bool MaskBit(int mask, int x, int y)
        {
            switch (mask)
            {
                case 0: return (x + y) % 2 == 0;
                case 1: return y % 2 == 0;
                case 2: return x % 3 == 0;
                case 3: return (x + y) % 3 == 0;
                case 4: return (x / 3 + y / 2) % 2 == 0;
                case 5: return x * y % 2 + x * y % 3 == 0;
                case 6: return (x * y % 2 + x * y % 3) % 2 == 0;
                default: return ((x + y) % 2 + x * y % 3) % 2 == 0;
            }
        }

        void ApplyMask(int mask)
        {
            for (int y = 0; y < Size; y++)
                for (int x = 0; x < Size; x++)
                    if (!function[y, x] && MaskBit(mask, x, y)) dark[y, x] = !dark[y, x];
        }

        /// The four penalty rules of ISO/IEC 18004 section 7.8.3; the mask with the lowest total is used.
        long Penalty()
        {
            long p = 0;
            for (int pass = 0; pass < 2; pass++)   // rows, then columns
                for (int a = 0; a < Size; a++)
                {
                    int run = 1;
                    for (int b = 1; b < Size; b++)
                    {
                        if (At(pass, a, b) == At(pass, a, b - 1)) run++;
                        else { if (run >= 5) p += run - 2; run = 1; }
                    }
                    if (run >= 5) p += run - 2;
                    for (int b = 0; b + 7 <= Size; b++)   // 1:1:3:1:1 with 4 light modules on one side (outside counts as light)
                        if (At(pass, a, b) && !At(pass, a, b + 1) && At(pass, a, b + 2) && At(pass, a, b + 3) && At(pass, a, b + 4) && !At(pass, a, b + 5) && At(pass, a, b + 6)
                            && (LightRun(pass, a, b - 4, b - 1) || LightRun(pass, a, b + 7, b + 10)))
                            p += 40;
                }
            int darkCount = 0;
            for (int y = 0; y < Size; y++)
                for (int x = 0; x < Size; x++)
                {
                    if (dark[y, x]) darkCount++;
                    if (x + 1 < Size && y + 1 < Size && dark[y, x] == dark[y, x + 1] && dark[y, x] == dark[y + 1, x] && dark[y, x] == dark[y + 1, x + 1]) p += 3;
                }
            int total = Size * Size;
            int k = (Math.Abs(darkCount * 20 - total * 10) + total - 1) / total - 1;
            p += k * 10;
            return p;
        }

        bool At(int pass, int a, int b) { return pass == 0 ? dark[a, b] : dark[b, a]; }

        bool LightRun(int pass, int a, int from, int to)
        {
            for (int b = from; b <= to; b++) if (b >= 0 && b < Size && At(pass, a, b)) return false;
            return true;
        }

        static void Append(List<bool> bits, int value, int count)
        {
            for (int i = count - 1; i >= 0; i--) bits.Add(((value >> i) & 1) != 0);
        }
    }
}
