using System.Runtime.InteropServices;
using IapAuther.Auth;

namespace IapAuther.Tests;

public sealed class MacOSKeychainInteropTests
{
    [Theory]
    [InlineData("genp", MacOSKeychainNativeTypes.SecGenericPasswordItemClass)]
    [InlineData("labl", MacOSKeychainNativeTypes.SecLabelItemAttr)]
    [InlineData("acct", MacOSKeychainNativeTypes.SecAccountItemAttr)]
    [InlineData("svce", MacOSKeychainNativeTypes.SecServiceItemAttr)]
    public void FourCharCodeConstants_MatchAppleSecurityHeaders(string fourCharCode, uint actual)
    {
        Assert.Equal(FourCharCode(fourCharCode[0], fourCharCode[1], fourCharCode[2], fourCharCode[3]), actual);
    }

    [Fact]
    public void NativeStructLayouts_Match64BitAppleAbi_AndAreBlittable()
    {
        var pointerSize = nint.Size;
        Assert.Equal(8 + pointerSize, Marshal.SizeOf<SecKeychainAttribute>());
        Assert.Equal(0, Marshal.OffsetOf<SecKeychainAttribute>(nameof(SecKeychainAttribute.Tag)));
        Assert.Equal(4, Marshal.OffsetOf<SecKeychainAttribute>(nameof(SecKeychainAttribute.Length)));
        Assert.Equal(8, Marshal.OffsetOf<SecKeychainAttribute>(nameof(SecKeychainAttribute.Data)));

        Assert.Equal(pointerSize * 2, Marshal.SizeOf<SecKeychainAttributeList>());
        Assert.Equal(0, Marshal.OffsetOf<SecKeychainAttributeList>(nameof(SecKeychainAttributeList.Count)));
        Assert.Equal(pointerSize, Marshal.OffsetOf<SecKeychainAttributeList>(nameof(SecKeychainAttributeList.Attr)));

        var attributes = new[]
        {
            new SecKeychainAttribute { Tag = MacOSKeychainNativeTypes.SecLabelItemAttr, Length = 10, Data = 0x1234 },
            new SecKeychainAttribute { Tag = MacOSKeychainNativeTypes.SecServiceItemAttr, Length = 10, Data = 0x1234 },
            new SecKeychainAttribute { Tag = MacOSKeychainNativeTypes.SecAccountItemAttr, Length = 20, Data = 0x5678 },
        };

        var handle = GCHandle.Alloc(attributes, GCHandleType.Pinned);
        try
        {
            Assert.NotEqual(nint.Zero, handle.AddrOfPinnedObject());
        }
        finally
        {
            handle.Free();
        }
    }

    private static uint FourCharCode(char a, char b, char c, char d) =>
        ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;
}
