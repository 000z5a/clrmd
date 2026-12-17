// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime.MacOS;
using Xunit;

namespace Microsoft.Diagnostics.Runtime.Tests
{
    public class MachOCoreBoundsTests
    {
        private const uint MachHeader64Magic = 0xfeedfacf;
        private const uint Arm64CpuType = 0x0100000c;
        private const uint MachOCoreFileType = 4;
        private const uint MachODylinkerFileType = 7;
        private const uint Segment64Command = 0x19;
        private const uint ThreadCommand = 4;
        private const uint Arm64ThreadStateFlavor = 6;
        private const uint Arm64ThreadStateCount = 68;
        private const int Arm64StackPointerOffset = 248;
        private const ulong ThreadInfoAddress = 0x7fff_ffff_0000_0000;

        private const uint MachHeaderSize = 32;
        private const uint SegmentCommandSize = 72;
        private const uint ThreadCommandSize = 16 + Arm64ThreadStateCount * sizeof(uint);
        private const ulong SegmentAddress = 0x1_0000_0000;
        private const ulong SegmentFileOffset = MachHeaderSize + SegmentCommandSize;
        private const ulong SegmentFileSize = 0x1000;
        private const ulong SegmentVmSize = 0x8000;

        [Fact]
        public void DylinkerScanDoesNotReadPastSegmentFileSize()
        {
            using MemoryStream stream = CreateCoreWithDylinkerHeaderPastSegmentFileSize();
            using MachOCoreReader reader = new("test.core", stream, leaveOpen: false);

            Assert.Empty(reader.EnumerateModules());
        }

        [Fact]
        public void ThreadsWithTheSameStackPointerKeepTheirOwnIds()
        {
            (uint Id, ulong StackPointer, ulong X0)[] threads =
            {
                (101, 0x7000_1000, 1),
                (102, 0, 2),
                (103, 0, 3),
            };

            using MemoryStream stream = CreateCoreWithThreads(threads);
            using MachOCoreReader reader = new("test.core", stream, leaveOpen: false);

            Assert.Equal(threads.Select(t => t.Id), reader.EnumerateOSThreadIds().OrderBy(id => id));

            foreach ((uint id, _, ulong x0) in threads)
            {
                byte[] context = new byte[Marshal.SizeOf<Arm64Context>()];
                Assert.True(reader.GetThreadContext(id, 0, context));
                Assert.Equal(x0, MemoryMarshal.Read<Arm64Context>(context).X0);
            }
        }

        private static MemoryStream CreateCoreWithThreads((uint Id, ulong StackPointer, ulong X0)[] threads)
        {
            MemoryStream stream = new();
            using BinaryWriter writer = new(stream, System.Text.Encoding.UTF8, leaveOpen: true);

            uint commandBytes = (uint)threads.Length * ThreadCommandSize + SegmentCommandSize;
            WriteMachHeader(
                writer,
                fileType: MachOCoreFileType,
                commandCount: (uint)threads.Length + 1,
                commandBytes: commandBytes);

            foreach ((_, ulong stackPointer, ulong x0) in threads)
            {
                byte[] state = new byte[Arm64ThreadStateCount * sizeof(uint)];
                System.BitConverter.GetBytes(x0).CopyTo(state, 0);
                System.BitConverter.GetBytes(stackPointer).CopyTo(state, Arm64StackPointerOffset);

                writer.Write(ThreadCommand);
                writer.Write(ThreadCommandSize);
                writer.Write(Arm64ThreadStateFlavor);
                writer.Write(Arm64ThreadStateCount);
                writer.Write(state);
            }

            ulong threadInfoSize = 24 + (ulong)threads.Length * 16;
            writer.Write(Segment64Command);
            writer.Write(SegmentCommandSize);
            writer.Write(new byte[16]);
            writer.Write(ThreadInfoAddress);
            writer.Write(threadInfoSize);
            writer.Write((ulong)(MachHeaderSize + commandBytes));
            writer.Write(threadInfoSize);
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(0u);

            writer.Write(System.Text.Encoding.ASCII.GetBytes("THREADINFO\0\0\0\0\0\0"));
            writer.Write(4242u);
            writer.Write((uint)threads.Length);
            foreach ((uint id, ulong stackPointer, _) in threads)
            {
                writer.Write(id);
                writer.Write(0u);
                writer.Write(stackPointer);
            }

            stream.Position = 0;
            return stream;
        }

        private static MemoryStream CreateCoreWithDylinkerHeaderPastSegmentFileSize()
        {
            MemoryStream stream = new();
            using BinaryWriter writer = new(stream, System.Text.Encoding.UTF8, leaveOpen: true);

            WriteMachHeader(
                writer,
                fileType: MachOCoreFileType,
                commandCount: 1,
                commandBytes: SegmentCommandSize);

            writer.Write(Segment64Command);
            writer.Write(SegmentCommandSize);
            writer.Write(new byte[16]);
            writer.Write(SegmentAddress);
            writer.Write(SegmentVmSize);
            writer.Write(SegmentFileOffset);
            writer.Write(SegmentFileSize);
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(0u);
            writer.Write(0u);

            writer.Write(new byte[checked((int)SegmentFileSize)]);

            WriteMachHeader(
                writer,
                fileType: MachODylinkerFileType,
                commandCount: uint.MaxValue,
                commandBytes: 0);

            stream.Position = 0;
            return stream;
        }

        private static void WriteMachHeader(
            BinaryWriter writer,
            uint fileType,
            uint commandCount,
            uint commandBytes)
        {
            writer.Write(MachHeader64Magic);
            writer.Write(Arm64CpuType);
            writer.Write(0u);
            writer.Write(fileType);
            writer.Write(commandCount);
            writer.Write(commandBytes);
            writer.Write(0u);
            writer.Write(0u);
        }
    }
}
