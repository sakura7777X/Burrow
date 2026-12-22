namespace Vault.Core;

/// <summary>Windows 的状态码和权限位。放在核心里，方便在没有 Windows 的地方测试。</summary>
public static class Nt
{
    public const int Success = 0;
    public const int AccessDenied = unchecked((int)0xC0000022);
    public const int ObjectNameNotFound = unchecked((int)0xC0000034);
    public const int ObjectNameInvalid = unchecked((int)0xC0000033);
    public const int ObjectNameCollision = unchecked((int)0xC0000035);
    public const int ObjectPathNotFound = unchecked((int)0xC000003A);
    public const int NotADirectory = unchecked((int)0xC0000103);
    public const int FileIsADirectory = unchecked((int)0xC00000BA);
    public const int EndOfFile = unchecked((int)0xC0000011);
    public const int DiskFull = unchecked((int)0xC000007F);
    public const int InvalidDeviceRequest = unchecked((int)0xC0000010);
    public const int InvalidParameter = unchecked((int)0xC000000D);
    public const int UnexpectedIoError = unchecked((int)0xC00000E9);
    public const int DeviceNotReady = unchecked((int)0xC00000A3);
    public const int FileDeleted = unchecked((int)0xC0000123);
}

[Flags]
public enum Access : uint
{
    ReadData = 0x1,          // 目录：列出文件
    WriteData = 0x2,         // 目录：新建文件
    AppendData = 0x4,        // 目录：新建子目录
    ReadEa = 0x8,
    WriteEa = 0x10,
    Execute = 0x20,
    DeleteChild = 0x40,
    ReadAttributes = 0x80,
    WriteAttributes = 0x100,
    Delete = 0x10000,
    ReadControl = 0x20000,
    WriteDac = 0x40000,
    WriteOwner = 0x80000,
    Synchronize = 0x100000,

    AnyRead = ReadData | Execute,
    AnyWrite = WriteData | AppendData | WriteEa | WriteAttributes | WriteDac | WriteOwner,
}

public static class CreateOpt
{
    public const uint DirectoryFile = 0x1;
    public const uint NonDirectoryFile = 0x40;
    public const uint DeleteOnClose = 0x1000;

    // CreateOptions 的最高 8 位是“怎么打开”
    public const uint Supersede = 0, Open = 1, Create = 2, OpenIf = 3, Overwrite = 4, OverwriteIf = 5;
    public static uint Disposition(uint options) => (options >> 24) & 0xff;
}

public static class Attr
{
    public const uint Directory = 0x10;
    public const uint Archive = 0x20;
}
