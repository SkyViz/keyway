// SPDX-License-Identifier: Apache-2.0
// Vote 10: the QR encoder for two-factor setup. It is checked two ways:
// - against numbers printed in ISO/IEC 18004 (capacities, block layout, format and version words, alignment positions);
// - with an independent reader written here from the standard, which finds the function patterns itself, unmasks, undoes
//   the interleaving, checks every Reed-Solomon block by its syndromes and decodes the bytes back.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class QrTests
    {
        [Test]
        public static void SizesAndWordsMatchTheStandard()
        {
            int[] cap = { 0, 14, 26, 42, 62, 84, 106, 122, 152, 180, 213 };   // byte mode, level M (table 7)
            for (int v = 1; v <= 10; v++) Assert.Equal(cap[v], QrCode.ByteCapacity(v), "byte capacity of version " + v);
            Assert.Equal(2331, QrCode.ByteCapacity(40), "byte capacity of version 40");
            Assert.Equal(26, QrCode.TotalCodewords(1), "codewords v1");
            Assert.Equal(196, QrCode.TotalCodewords(7), "codewords v7");
            Assert.Equal(3706, QrCode.TotalCodewords(40), "codewords v40");
            // error correction blocks at level M (table 9): count, ECC codewords per block
            int[,] blocks = { { 1, 1, 10 }, { 5, 2, 24 }, { 10, 5, 26 }, { 21, 17, 26 }, { 40, 49, 28 } };
            for (int i = 0; i < blocks.GetLength(0); i++)
            {
                Assert.Equal(blocks[i, 1], QrCode.BlockCount(blocks[i, 0]), "blocks of version " + blocks[i, 0]);
                Assert.Equal(blocks[i, 2], QrCode.EccCodewordsPerBlock(blocks[i, 0]), "ECC per block of version " + blocks[i, 0]);
            }
            string[] formats = { "101010000010010", "101000100100101", "101111001111100", "101101101001011",
                                 "100010111111001", "100000011001110", "100111110010111", "100101010100000" };   // level M (annex C)
            for (int m = 0; m < 8; m++) Assert.Equal(formats[m], Convert.ToString(QrCode.FormatWord(m), 2).PadLeft(15, '0'), "format word for mask " + m);
            Assert.Equal(0x07C94, QrCode.VersionWord(7), "version word 7");
            Assert.Equal(0x085BC, QrCode.VersionWord(8), "version word 8");
            Assert.Equal(0x28C69, QrCode.VersionWord(40), "version word 40");
            Assert.Equal("", string.Join(",", QrCode.AlignmentPositions(1)), "alignment v1");
            Assert.Equal("6,18", string.Join(",", QrCode.AlignmentPositions(2)), "alignment v2");
            Assert.Equal("6,22,38", string.Join(",", QrCode.AlignmentPositions(7)), "alignment v7");
            Assert.Equal("6,34,60,86,112,138", string.Join(",", QrCode.AlignmentPositions(32)), "alignment v32");
            Assert.Equal("6,30,58,86,114,142,170", string.Join(",", QrCode.AlignmentPositions(40)), "alignment v40");
            Assert.Equal(0x13, (int)QrCode.GfMul(0x87, 0x02), "GF(256) wraps by 0x11D");
        }

        [Test]
        public static void EveryCodeReadsBack()
        {
            Random rnd = new Random(10);
            List<byte[]> inputs = new List<byte[]>();
            inputs.Add(new byte[0]);
            inputs.Add(Encoding.UTF8.GetBytes("otpauth://totp/Keyway%20Acme:maya?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Keyway%20Acme&algorithm=SHA1&digits=6&period=30"));
            for (int v = 1; v <= 40; v++)   // the largest payload of every version, so each layout is used
            {
                byte[] b = new byte[QrCode.ByteCapacity(v)];
                rnd.NextBytes(b);
                inputs.Add(b);
            }
            for (int i = 0; i < 20; i++) { byte[] b = new byte[rnd.Next(0, 400)]; rnd.NextBytes(b); inputs.Add(b); }
            HashSet<int> masks = new HashSet<int>();
            foreach (byte[] input in inputs)
            {
                QrCode q = QrCode.Encode(input);
                Assert.Equal(q.Version * 4 + 17, q.Size, "size");
                int fit = 1; while (QrCode.ByteCapacity(fit) < input.Length) fit++;
                Assert.Equal(fit, q.Version, "the smallest version that fits " + input.Length + " bytes");
                byte[] back = Read(q);
                Assert.True(back.SequenceEqual(input), "reads back (" + input.Length + " bytes, version " + q.Version + ", mask " + q.Mask + ")");
                masks.Add(q.Mask);
            }
            Assert.True(masks.Count >= 3, "the penalty rules pick different masks (" + string.Join(",", masks) + ")");
            bool threw = false;
            try { QrCode.Encode(new byte[2332]); } catch (ArgumentException) { threw = true; }
            Assert.True(threw, "too long for version 40 is refused");
            string term = QrCode.EncodeText("hi").ToTerminal(false);
            Assert.Equal((21 + 8 + 1) / 2, term.Split('\n').Length - 1, "terminal form: two rows per line, with the quiet zone");
        }

        // ---- an independent reader ----

        /// The data mask conditions as ISO/IEC 18004 table 10 writes them: i is the row, j the column (vote 10b, P4: the reader
        /// must not borrow the encoder's formulas).
        static bool StdMask(int reference, int i, int j)
        {
            switch (reference)
            {
                case 0: return (i + j) % 2 == 0;                        // 000
                case 1: return i % 2 == 0;                              // 001
                case 2: return j % 3 == 0;                              // 010
                case 3: return (i + j) % 3 == 0;                        // 011
                case 4: return (i / 2 + j / 3) % 2 == 0;                // 100
                case 5: return (i * j) % 2 + (i * j) % 3 == 0;          // 101
                case 6: return ((i * j) % 2 + (i * j) % 3) % 2 == 0;    // 110
                default: return ((i + j) % 2 + (i * j) % 3) % 2 == 0;   // 111
            }
        }

        [Test]
        public static void MasksMatchTheStandard()
        {
            for (int m = 0; m < 8; m++)
                for (int y = 0; y < 30; y++)
                    for (int x = 0; x < 30; x++)
                        Assert.Equal(StdMask(m, y, x), QrCode.MaskBit(m, x, y), "mask " + m + " at column " + x + ", row " + y);
            // mask 100 starts with this 6x6 tile (rows top to bottom)
            string[] tile = { "111000", "111000", "000111", "000111", "111000", "111000" };
            for (int y = 0; y < 6; y++) for (int x = 0; x < 6; x++) Assert.Equal(tile[y][x] == '1', QrCode.MaskBit(4, x, y), "mask 100 tile");
        }

        static byte[] Read(QrCode q)
        {
            int n = q.Size, ver = (n - 17) / 4;
            // finder patterns
            foreach (int[] c in new[] { new[] { 3, 3 }, new[] { n - 4, 3 }, new[] { 3, n - 4 } })
                for (int dy = -3; dy <= 3; dy++)
                    for (int dx = -3; dx <= 3; dx++)
                    {
                        int d = Math.Max(Math.Abs(dx), Math.Abs(dy));
                        Assert.Equal(d != 2, q[c[0] + dx, c[1] + dy], "finder module");
                    }
            for (int i = 8; i < n - 8; i++) { Assert.Equal(i % 2 == 0, q[i, 6], "timing row"); Assert.Equal(i % 2 == 0, q[6, i], "timing column"); }
            Assert.True(q[8, n - 8], "the dark module");
            // format word, both copies
            int f1 = 0, f2 = 0;
            int[][] first = new int[15][], second = new int[15][];
            for (int i = 0; i <= 5; i++) first[i] = new[] { 8, i };
            first[6] = new[] { 8, 7 }; first[7] = new[] { 8, 8 }; first[8] = new[] { 7, 8 };
            for (int i = 9; i < 15; i++) first[i] = new[] { 14 - i, 8 };
            for (int i = 0; i < 8; i++) second[i] = new[] { n - 1 - i, 8 };
            for (int i = 8; i < 15; i++) second[i] = new[] { 8, n - 15 + i };
            for (int i = 0; i < 15; i++) { if (q[first[i][0], first[i][1]]) f1 |= 1 << i; if (q[second[i][0], second[i][1]]) f2 |= 1 << i; }
            Assert.Equal(f1, f2, "both format copies agree");
            int fmt = f1 ^ 0x5412;
            Assert.Equal(0, fmt >> 13, "level M");
            int mask = (fmt >> 10) & 7;
            Assert.Equal(q.Mask, mask, "format names the mask");
            // which modules are not data
            bool[,] reserved = new bool[n, n];
            Action<int, int, int, int> box = (x0, y0, w, h) => { for (int y = y0; y < y0 + h; y++) for (int x = x0; x < x0 + w; x++) if (x >= 0 && y >= 0 && x < n && y < n) reserved[y, x] = true; };
            box(0, 0, 9, 9); box(n - 8, 0, 8, 9); box(0, n - 8, 9, 8);   // finders, separators, format
            box(6, 0, 1, n); box(0, 6, n, 1);                             // timing
            int[] al = QrCode.AlignmentPositions(ver);
            foreach (int ay in al) foreach (int ax in al) if (!(ax < 9 && ay < 9 || ax >= n - 8 && ay < 9 || ax < 9 && ay >= n - 8)) box(ax - 2, ay - 2, 5, 5);
            if (ver >= 7) { box(n - 11, 0, 3, 6); box(0, n - 11, 6, 3); }
            // read the zigzag, unmasking as we go
            List<bool> bits = new List<bool>();
            for (int right = n - 1; right >= 1; right -= 2)
            {
                if (right == 6) right = 5;
                bool up = ((right + 1) & 2) == 0;
                for (int k = 0; k < n; k++)
                {
                    int y = up ? n - 1 - k : k;
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        if (!reserved[y, x]) bits.Add(q[x, y] ^ StdMask(mask, y, x));
                    }
                }
            }
            int total = QrCode.TotalCodewords(ver);
            Assert.True(bits.Count >= total * 8, "enough data modules");
            byte[] cw = new byte[total];
            for (int i = 0; i < total * 8; i++) if (bits[i]) cw[i >> 3] |= (byte)(0x80 >> (i & 7));
            // undo the interleaving
            int nb = QrCode.BlockCount(ver), ecc = QrCode.EccCodewordsPerBlock(ver);
            int nShort = nb - total % nb, shortLen = total / nb;
            List<byte>[] blocks = new List<byte>[nb];
            for (int b = 0; b < nb; b++) blocks[b] = new List<byte>();
            int o = 0;
            for (int i = 0; i < shortLen - ecc + 1; i++)
                for (int b = 0; b < nb; b++)
                    if (i < shortLen - ecc || b >= nShort) blocks[b].Add(cw[o++]);
            for (int i = 0; i < ecc; i++) for (int b = 0; b < nb; b++) blocks[b].Add(cw[o++]);
            Assert.Equal(total, o, "every codeword used");
            List<byte> data = new List<byte>();
            foreach (List<byte> blk in blocks)
            {
                for (int s = 0; s < ecc; s++)   // syndrome S_s = c(alpha^s) must be 0
                {
                    int alpha = 1; for (int e = 0; e < s; e++) alpha = QrCode.GfMul(alpha, 2);
                    int acc = 0;
                    foreach (byte c in blk) acc = QrCode.GfMul(acc, alpha) ^ c;
                    Assert.Equal(0, acc, "Reed-Solomon syndrome " + s);
                }
                data.AddRange(blk.Take(blk.Count - ecc));
            }
            // byte mode segment
            Func<int, int, int> take = (from, count) => { int v = 0; for (int i = 0; i < count; i++) v = v << 1 | ((data[(from + i) >> 3] >> (7 - ((from + i) & 7))) & 1); return v; };
            Assert.Equal(4, take(0, 4), "byte mode");
            int cb = ver <= 9 ? 8 : 16;
            int len = take(4, cb);
            byte[] r = new byte[len];
            for (int i = 0; i < len; i++) r[i] = (byte)take(4 + cb + 8 * i, 8);
            return r;
        }
    }
}
